#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

verify_rust() {
  cargo fmt --all -- --check
  cargo clippy --locked --all-targets --all-features -- -D warnings
  cargo test --locked --all-features

  mkdir -p /tmp/codex
  crd_file="$(mktemp /tmp/codex/tunnellb-crd.XXXXXX)"
  trap 'rm -f "$crd_file"' EXIT
  cargo run --locked -- crd > "$crd_file"
  diff -u charts/tunnellb/crds/servers.yaml "$crd_file"
}

verify_helm() {
  local chart=(tunnellb charts/tunnellb --namespace tunnellb-system)
  local defaults monitored

  # The API server CIDR is an offline validation fixture only.
  helm lint charts/tunnellb --strict \
    --namespace tunnellb-system \
    --set 'networkPolicy.apiServerCIDRs[0]=192.0.2.1/32'
  defaults="$(helm template "${chart[@]}" --include-crds \
    --set 'networkPolicy.apiServerCIDRs[0]=192.0.2.1/32')"
  [[ "$(grep -c 'value: "127.0.0.1:9090"' <<< "$defaults")" -eq 2 ]]
  [[ "$defaults" != *"kind: PodMonitor"* ]]

  monitored="$(helm template "${chart[@]}" \
    --set createNamespace=false \
    --set-string image.tag=metrics-test \
    --set metrics.enabled=true \
    --set metrics.podMonitor.enabled=true \
    --set metrics.connectorPort=9191)"
  [[ "$(grep -c '^kind: PodMonitor$' <<< "$monitored")" -eq 2 ]]
  [[ "$(grep -c 'key: tunnellb.io/ssh-job' <<< "$monitored")" -eq 2 ]]
  grep -Fq 'value: "0.0.0.0:9191"' <<< "$monitored"

  if helm template "${chart[@]}" --set metrics.enabled=true \
    --set-string image.tag=0.3.0 > /dev/null 2>&1; then
    echo "Expected the chart to reject metrics on unsupported images" >&2

    return 1
  fi

  if helm template "${chart[@]}" --set metrics.podMonitor.enabled=true > /dev/null 2>&1; then
    echo "Expected the chart to reject PodMonitors when metrics are disabled" >&2

    return 1
  fi
}

if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [all|rust|helm]" >&2

  exit 2
fi

case "${1:-all}" in
  all)
    verify_rust
    verify_helm
    ;;
  rust)
    verify_rust
    ;;
  helm)
    verify_helm
    ;;
  *)
    echo "Usage: $0 [all|rust|helm]" >&2

    exit 2
    ;;
esac
