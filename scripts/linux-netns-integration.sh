#!/usr/bin/env bash
set -euo pipefail

# Runs ayaFlow against a disposable network namespace and veth pair. The agent
# attaches to the host end, while the namespace generates TCP and UDP traffic.
# It deliberately uses only standard Linux tools available on CI runners.

if [[ ${EUID} -ne 0 ]]; then
    echo "This integration test must run as root." >&2
    exit 1
fi

for command in ip curl python3; do
    if ! command -v "${command}" >/dev/null 2>&1; then
        echo "Missing required command: ${command}" >&2
        exit 1
    fi
done

if [[ ! -r /sys/kernel/btf/vmlinux ]]; then
    echo "BTF is required to run the eBPF integration test." >&2
    exit 1
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
agent_bin="${AYAFLOW_BIN:-${repo_root}/target/debug/ayaflow}"
bpf_object="${AYAFLOW_EBPF_OBJECT:-${repo_root}/ayaflow-ebpf/target/bpfel-unknown-none/debug/ayaflow}"
namespace="af-it-$$"
host_if="afh$$"
namespace_if="afn$$"
temp_dir="$(mktemp -d)"
api_port="$(python3 - <<'PY'
import socket

with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
)"
agent_pid=""

cleanup() {
    status=$?
    if [[ -n "${agent_pid}" ]] && kill -0 "${agent_pid}" 2>/dev/null; then
        kill "${agent_pid}" 2>/dev/null || true
        wait "${agent_pid}" 2>/dev/null || true
    fi
    if [[ ${status} -ne 0 ]]; then
        echo "ayaFlow integration test failed. Agent log:" >&2
        if [[ -f "${temp_dir}/agent.log" ]]; then
            cat "${temp_dir}/agent.log" >&2
        fi
    fi
    ip netns del "${namespace}" 2>/dev/null || true
    rm -rf "${temp_dir}"
    exit "${status}"
}
trap cleanup EXIT

[[ -x "${agent_bin}" ]] || { echo "Agent binary not found: ${agent_bin}" >&2; exit 1; }
[[ -f "${bpf_object}" ]] || { echo "eBPF object not found: ${bpf_object}" >&2; exit 1; }

ip netns add "${namespace}"
ip link add "${host_if}" type veth peer name "${namespace_if}"
ip link set "${namespace_if}" netns "${namespace}"
ip addr add 198.18.0.1/30 dev "${host_if}"
ip -6 addr add fd42:af::1/64 dev "${host_if}" nodad
ip link set "${host_if}" up
ip -n "${namespace}" link set lo up
ip -n "${namespace}" addr add 198.18.0.2/30 dev "${namespace_if}"
ip -n "${namespace}" -6 addr add fd42:af::2/64 dev "${namespace_if}" nodad
ip -n "${namespace}" link set "${namespace_if}" up

if command -v ethtool >/dev/null 2>&1; then
    offloads='^(scatter-gather|tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload):'
    ethtool -k "${host_if}" | grep -E "${offloads}"
    ip netns exec "${namespace}" ethtool -k "${namespace_if}" | grep -E "${offloads}"
fi

AYAFLOW_EBPF_OBJECT="${bpf_object}" RUST_LOG=info "${agent_bin}" \
    --interface "${host_if}" \
    --port "${api_port}" \
    --db-path "${temp_dir}/traffic.db" \
    --connection-timeout 5 \
    --deep-inspect --enable-ipv6 >"${temp_dir}/agent.log" 2>&1 &
agent_pid=$!

for _ in $(seq 1 50); do
    if curl --fail --silent "http://127.0.0.1:${api_port}/api/health" >/dev/null; then
        break
    fi
    sleep 0.1
done
curl --fail --silent "http://127.0.0.1:${api_port}/api/health" >/dev/null

python3 "${repo_root}/scripts/linux-netns-l7.py" "${namespace}" "${api_port}"
