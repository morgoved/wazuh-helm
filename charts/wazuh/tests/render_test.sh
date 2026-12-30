#!/usr/bin/env bash
# Render tests for the dashboard Gateway API resources (HTTPRoute / ListenerSet /
# BackendTLSPolicy / Certificate) and for the config templating fix (#173).
#
# Usage: charts/wazuh/tests/render_test.sh
# Requires: helm and yq on PATH. No cluster access needed (pure `helm template`).
# With docker available, the rendered manager configuration is also validated by
# `wazuh-manager-conf validate` in the manager image.
# Fetches the chart's dependencies (cert-manager) on every run, so it works
# from a clean checkout without a manual `helm dependency build` step.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
RELEASE=test

helm dependency build "$CHART_DIR" >/dev/null

pass=0
fail=0

# Wazuh 5.0 has no default credentials: every render takes the test-only ones.
render() {
  helm template "$RELEASE" "$CHART_DIR" -f "$SCRIPT_DIR/credentials-values.yaml" "$@"
}

# render_only <template-path> [helm template args...]
# Renders a single template's manifest, so assertions can't accidentally
# match an unrelated resource elsewhere in the chart's output.
render_only() {
  local tmpl="$1"; shift
  render --show-only "$tmpl" "$@"
}

expect_success() {
  local name="$1"; shift
  if "$@" >/dev/null 2>/tmp/wazuh-render-test.err; then
    echo "PASS: $name"
    pass=$((pass + 1))
  else
    echo "FAIL: $name (expected helm template to succeed)"
    cat /tmp/wazuh-render-test.err
    fail=$((fail + 1))
  fi
}

expect_failure() {
  local name="$1"; shift
  if "$@" >/dev/null 2>/tmp/wazuh-render-test.err; then
    echo "FAIL: $name (expected helm template to fail, it succeeded)"
    fail=$((fail + 1))
  else
    echo "PASS: $name"
    pass=$((pass + 1))
  fi
}

assert_contains() {
  local name="$1" haystack="$2" needle="$3"
  if grep -qF -- "$needle" <<<"$haystack"; then
    echo "PASS: $name"
    pass=$((pass + 1))
  else
    echo "FAIL: $name (expected to find: $needle)"
    fail=$((fail + 1))
  fi
}

assert_not_contains() {
  local name="$1" haystack="$2" needle="$3"
  if grep -qF -- "$needle" <<<"$haystack"; then
    echo "FAIL: $name (expected NOT to find: $needle)"
    fail=$((fail + 1))
  else
    echo "PASS: $name"
    pass=$((pass + 1))
  fi
}

assert_eq() {
  local name="$1" got="$2" want="$3"
  if [ "$got" = "$want" ]; then
    echo "PASS: $name"
    pass=$((pass + 1))
  else
    echo "FAIL: $name (got: $got, want: $want)"
    fail=$((fail + 1))
  fi
}

LISTENERSET=templates/dashboard/listenerset.yaml
HTTPROUTE=templates/dashboard/httproute.yaml
BACKENDTLSPOLICY=templates/dashboard/backendtlspolicy.yaml
GATEWAY_CERTIFICATE=templates/dashboard/certificate.yaml
INGRESS=templates/dashboard/ingress.yaml
INDEXER_SECURITYCONFIG=templates/indexer/secret-securityconfig.yaml

echo "== dashboard Service labels =="
out=$(render_only templates/dashboard/service.yaml)
assert_eq "default labels render without an extra mapping" \
  "$(yq -o=json -I=0 '.metadata.labels' <<<"$out")" '{"app":"test-wazuh-dashboard"}'
out=$(render_only templates/dashboard/service.yaml \
  --set-string 'dashboard.service.labels.example\.com/team=security' \
  --set-string dashboard.service.labels.app=custom)
assert_eq "custom dashboard Service label is rendered" \
  "$(yq '.metadata.labels."example.com/team"' <<<"$out")" "security"
assert_eq "custom labels preserve the built-in dashboard Service app label" \
  "$(yq '.metadata.labels.app' <<<"$out")" "test-wazuh-dashboard"

echo "== default server images match the Wazuh appVersion =="
app_version=$(yq '.appVersion' "$CHART_DIR/Chart.yaml")
assert_eq "chart appVersion is 5.0.0" "$app_version" "5.0.0"
for workload in templates/indexer/statefulset.yaml templates/indexer/job.yaml; do
  out=$(render_only "$workload")
  assert_eq "$workload: wazuh-indexer uses the default server version" \
    "$(yq '.spec.template.spec.containers[] | select(.name == "wazuh-indexer") | .image' <<<"$out")" \
    "wazuh/wazuh-indexer:$app_version"
done
out=$(render_only templates/dashboard/deployment.yaml)
assert_eq "dashboard: wazuh-dashboard uses the default server version" \
  "$(yq '.spec.template.spec.containers[] | select(.name == "wazuh-dashboard") | .image' <<<"$out")" \
  "wazuh/wazuh-dashboard:$app_version"
for workload in templates/manager/master/statefulset.yaml templates/manager/worker/statefulset.yaml; do
  out=$(render_only "$workload")
  assert_eq "$workload: wazuh-manager uses the default server version" \
    "$(yq '.spec.template.spec.containers[] | select(.name == "wazuh-manager") | .image' <<<"$out")" \
    "wazuh/wazuh-manager:$app_version"
done

echo "== Gateway disabled (default): no Gateway API resource is rendered =="
expect_failure "no ListenerSet by default" render_only "$LISTENERSET"
expect_failure "no HTTPRoute by default" render_only "$HTTPROUTE"
expect_failure "no BackendTLSPolicy by default" render_only "$BACKENDTLSPOLICY"

echo "== Gateway enabled without parentRef.name must fail fast =="
expect_failure "missing parentRef.name" render --set dashboard.gateway.enabled=true

echo "== HTTP backend, attached via a chart-managed ListenerSet =="
gw_args=(--set dashboard.gateway.enabled=true --set dashboard.gateway.parentRef.name=my-gw)
out=$(render_only "$LISTENERSET" "${gw_args[@]}")
assert_contains "listener protocol is HTTP" "$out" "protocol: HTTP"
out=$(render_only "$HTTPROUTE" "${gw_args[@]}")
assert_contains "HTTPRoute parentRef targets the ListenerSet" "$out" "kind: ListenerSet"

echo "== Gateway enabled with edge TLS disabled never needs tls.secretName =="
expect_success "tls.enabled=false, certificate.create=false, no secretName" \
  render_only "$LISTENERSET" "${gw_args[@]}" --set dashboard.gateway.tls.enabled=false --set dashboard.gateway.tls.certificate.create=false

echo "== HTTPS backend (dashboard.enable_ssl) requires backendTLS.caCertificateRef.name =="
expect_failure "missing backendTLS.caCertificateRef.name" render "${gw_args[@]}" --set dashboard.enable_ssl=true

backend_tls_args=("${gw_args[@]}" --set dashboard.enable_ssl=true --set dashboard.gateway.backendTLS.caCertificateRef.name=dashboard-ca-bundle)
out=$(render_only "$BACKENDTLSPOLICY" "${backend_tls_args[@]}")
assert_contains "BackendTLSPolicy CA ref is a ConfigMap" "$out" "kind: ConfigMap"
assert_contains "BackendTLSPolicy CA ref name is passed through" "$out" "name: dashboard-ca-bundle"
assert_contains "BackendTLSPolicy hostname matches the dashboard certificate SAN" "$out" "hostname: test-wazuh-dashboard"

echo "== Edge TLS: a generated Certificate requires tls.issuerRef.name =="
expect_failure "missing tls.issuerRef.name" render "${gw_args[@]}" --set dashboard.gateway.tls.enabled=true

edge_tls_args=("${gw_args[@]}" --set dashboard.gateway.tls.enabled=true --set dashboard.gateway.tls.issuerRef.name=my-issuer)
out=$(render_only "$GATEWAY_CERTIFICATE" "${edge_tls_args[@]}")
assert_contains "gateway edge Certificate is rendered" "$out" "name: test-wazuh-dashboard-letsencrypt"
out=$(render_only "$LISTENERSET" "${edge_tls_args[@]}")
assert_contains "listener uses HTTPS" "$out" "protocol: HTTPS"

echo "== Edge TLS: certificate.create=false requires tls.secretName =="
expect_failure "missing tls.secretName" render "${gw_args[@]}" --set dashboard.gateway.tls.enabled=true --set dashboard.gateway.tls.certificate.create=false

echo "== Edge TLS: an existing Secret skips Certificate creation =="
existing_secret_args=("${gw_args[@]}" --set dashboard.gateway.tls.enabled=true --set dashboard.gateway.tls.certificate.create=false --set dashboard.gateway.tls.secretName=my-existing-secret)
out=$(render_only "$LISTENERSET" "${existing_secret_args[@]}")
assert_contains "listener references the existing secret" "$out" "name: my-existing-secret"
expect_failure "no Certificate is generated" render_only "$GATEWAY_CERTIFICATE" "${existing_secret_args[@]}"

echo "== Direct Gateway attachment (dashboard.gateway.listenerSet.enabled=false) =="
direct_attach_args=("${gw_args[@]}" --set dashboard.gateway.listenerSet.enabled=false)
expect_failure "no ListenerSet is rendered" render_only "$LISTENERSET" "${direct_attach_args[@]}"
out=$(render_only "$HTTPROUTE" "${direct_attach_args[@]}")
assert_contains "HTTPRoute parentRef targets the Gateway directly" "$out" "kind: Gateway"
assert_contains "HTTPRoute parentRef name is the parent Gateway" "$out" "name: my-gw"

echo "== Ingress and Gateway can coexist =="
coexist_args=(--set dashboard.ingress.enabled=true "${gw_args[@]}")
out=$(render_only "$INGRESS" "${coexist_args[@]}")
assert_contains "Ingress is still rendered" "$out" "kind: Ingress"
out=$(render_only "$HTTPROUTE" "${coexist_args[@]}")
assert_contains "HTTPRoute is rendered alongside the Ingress" "$out" "kind: HTTPRoute"

sso_args=(
  --set dashboard.sso.oidc.enabled=true
  --set dashboard.sso.oidc.existingSecret=my-oidc-secret
  --set dashboard.sso.oidc.url=https://issuer.example.com/auth
  --set dashboard.sso.oidc.logoutUrl=https://issuer.example.com/logout
  --set dashboard.sso.saml.enabled=true
  --set dashboard.sso.saml.metadataUrl=https://idp.example.com/metadata
  --set dashboard.sso.saml.idpEntityId=https://idp.example.com/entity
  --set dashboard.sso.saml.exchangeKey=exchange-key
)

echo "== SSO callback URLs are derived from the selected public dashboard endpoint =="
out=$(render_only "$INDEXER_SECURITYCONFIG" "${gw_args[@]}" "${sso_args[@]}" --set dashboard.gateway.host=gw.example.org --set dashboard.gateway.tls.enabled=false)
assert_contains "SAML uses http:// when Gateway TLS is disabled" "$out" "kibana_url: http://gw.example.org"
out=$(render_only "$INDEXER_SECURITYCONFIG" "${gw_args[@]}" "${sso_args[@]}" --set dashboard.gateway.host=gw.example.org --set dashboard.gateway.tls.enabled=true --set dashboard.gateway.tls.issuerRef.name=my-issuer)
assert_contains "SAML uses https:// when Gateway TLS is enabled" "$out" "kibana_url: https://gw.example.org"
out=$(render_only "templates/dashboard/configmap.yaml" "${gw_args[@]}" "${sso_args[@]}" --set dashboard.gateway.host=gw.example.org --set dashboard.gateway.tls.enabled=false)
assert_contains "OIDC uses http:// when Gateway TLS is disabled" "$out" "base_redirect_url: http://gw.example.org"
out=$(render_only "templates/dashboard/configmap.yaml" "${gw_args[@]}" "${sso_args[@]}" --set dashboard.gateway.host=gw.example.org --set dashboard.gateway.tls.enabled=true --set dashboard.gateway.tls.issuerRef.name=my-issuer)
assert_contains "OIDC uses https:// when Gateway TLS is enabled" "$out" "base_redirect_url: https://gw.example.org"
expect_failure "empty Gateway host fails rendering" \
  render_only "$INDEXER_SECURITYCONFIG" "${gw_args[@]}" "${sso_args[@]}" --set-string dashboard.gateway.host=''
out=$(render_only "$INDEXER_SECURITYCONFIG" "${gw_args[@]}" "${sso_args[@]}" --set dashboard.gateway.host=gw.example.org --set dashboard.sso.oidc.baseRedirectUrl=https://override.example.org --set dashboard.sso.saml.kibanaUrl=https://override.example.org)
assert_contains "explicit SSO URLs take precedence over derived URLs" "$out" "kibana_url: https://override.example.org"
out=$(render_only "templates/dashboard/configmap.yaml" "${gw_args[@]}" "${sso_args[@]}" --set dashboard.gateway.host=gw.example.org --set dashboard.sso.oidc.baseRedirectUrl=https://override.example.org --set dashboard.sso.saml.kibanaUrl=https://override.example.org)
assert_contains "explicit SSO URLs take precedence over derived URLs" "$out" "base_redirect_url: https://override.example.org"
out=$(render_only "$INDEXER_SECURITYCONFIG" --set dashboard.ingress.enabled=true --set dashboard.ingress.host=ing.example.org --set dashboard.gateway.enabled=true --set dashboard.gateway.parentRef.name=my-gw --set dashboard.gateway.host=gw.example.org --set dashboard.gateway.tls.enabled=false "${sso_args[@]}")
assert_contains "Ingress host wins and keeps the existing HTTPS fallback" "$out" "kibana_url: https://ing.example.org"
out=$(render_only "templates/dashboard/configmap.yaml" --set dashboard.ingress.enabled=true --set dashboard.ingress.host=ing.example.org --set dashboard.gateway.enabled=true --set dashboard.gateway.parentRef.name=my-gw --set dashboard.gateway.host=gw.example.org --set dashboard.gateway.tls.enabled=false "${sso_args[@]}")
assert_contains "Ingress host wins and keeps the existing HTTPS fallback" "$out" "base_redirect_url: https://ing.example.org"
out=$(render_only "$INDEXER_SECURITYCONFIG" "${sso_args[@]}")
assert_contains "SAML keeps the legacy HTTPS fallback when no frontend is enabled" "$out" "kibana_url: https://wazuh.example.com"
out=$(render_only "templates/dashboard/configmap.yaml" "${sso_args[@]}")
assert_contains "OIDC gets a complete legacy HTTPS fallback when no frontend is enabled" "$out" "base_redirect_url: https://wazuh.example.com"
expect_failure "direct Gateway attachment without explicit SSO URLs must fail" \
  render_only "$INDEXER_SECURITYCONFIG" "${gw_args[@]}" "${sso_args[@]}" --set dashboard.gateway.listenerSet.enabled=false

echo "== #173: single-quoted include() inside a templated config block renders through tpl =="
cat >/tmp/wazuh-render-test-173-values.yaml <<'EOF'
indexer:
  config:
    rolesMapping: |-
      _meta:
        type: "rolesmapping"
        config_version: 2
      all_access:
        backend_roles:
          - '{{ include "wazuh.indexer.fullname" . }}-admins'
EOF
out=$(render_only "$INDEXER_SECURITYCONFIG" -f /tmp/wazuh-render-test-173-values.yaml)
assert_contains "a single-quoted include in rolesMapping renders through tpl" "$out" \
  "- 'test-wazuh-admins'"
rm -f /tmp/wazuh-render-test-173-values.yaml

MANAGER_CONFIGMAP=templates/manager/configmap.yaml
MASTER_STS=templates/manager/master/statefulset.yaml
WORKER_STS=templates/manager/worker/statefulset.yaml

echo "== global.networkPolicy.dns drives the DNS egress of every NetworkPolicy =="
DNS_PORTS='- protocol: UDP|          port: 53|        - protocol: TCP|          port: 53|'
for np in templates/dashboard/networkpolicy.yaml templates/indexer/networkpolicy.yaml \
          templates/manager/master/networkpolicy.yaml templates/manager/worker/networkpolicy.yaml; do
  out=$(render_only "$np" | tr '\n' '|')
  assert_contains "$np: default allows udp and tcp 53 to kube-dns/coredns" "$out" \
    "${DNS_PORTS}      to:|        - namespaceSelector:|            matchLabels:|              kubernetes.io/metadata.name: kube-system|          podSelector:|            matchLabels:|              k8s-app: kube-dns|"
  assert_contains "$np: default keeps coredns" "$out" 'k8s-app: coredns|'
  out=$(render_only "$np" --set-json 'global.networkPolicy.dns.to=[{"ipBlock":{"cidr":"169.254.25.10/32"}}]' | tr '\n' '|')
  assert_contains "$np: custom peers replace the defaults" "$out" "${DNS_PORTS}      to:|        - ipBlock:|            cidr: 169.254.25.10/32|"
  assert_not_contains "$np: custom peers drop kube-dns" "$out" 'k8s-app: kube-dns'
  out=$(render_only "$np" --set-json 'global.networkPolicy.dns.to=[]' | tr '\n' '|')
  assert_contains "$np: an empty list allows 53 anywhere" "$out" "$DNS_PORTS"
  assert_not_contains "$np: an empty list renders no to" "$out" "${DNS_PORTS}      to:"
  out=$(render_only "$np" --set global.networkPolicy=null | tr '\n' '|')
  assert_contains "$np: absent global.networkPolicy (--reuse-values) keeps kube-dns" "$out" "k8s-app: kube-dns|"
done
expect_failure "the schema rejects an unknown DNS peer type" render_only templates/manager/worker/networkpolicy.yaml \
  --set-json 'global.networkPolicy.dns.to=[{"toFQDNs":"x"}]'
echo "== indexer transport TLS: nodes publish their DNS name =="
out=$(render_only templates/indexer/configmap.yaml)
assert_contains "publish_host is the pod name under the nodes Service" "$out" 'network.publish_host: ${NODE_NAME}.test-wazuh-indexer-nodes.${KUBERNETES_NAMESPACE}.svc.cluster.local'
out=$(render_only templates/indexer/configmap.yaml --set indexer.replicas=2)
assert_contains "seed hosts are the pods' DNS names" "$out" "- test-wazuh-indexer-1.test-wazuh-indexer-nodes.default.svc.cluster.local"
out=$(render_only templates/indexer/service-nodes.yaml)
assert_contains "nodes Service publishes not-ready addresses" "$out" "publishNotReadyAddresses: true"
out=$(render_only templates/indexer/configmap.yaml --set indexer.snapshot.enabled=true)
assert_contains "snapshot path is path.repo" "$out" '- "/mnt/snapshots"'

echo "== securityadmin Job is not a name-prefix of the indexer StatefulSet =="
out=$(render_only templates/indexer/job.yaml)
assert_contains "Job is named <fullname>-indexer-securityadmin" "$out" "name: test-wazuh-indexer-securityadmin"
assert_eq "Job pod labels match the Job name" "$(grep -c 'job-name: test-wazuh-indexer-securityadmin$' <<<"$out")" "2"
out=$(render_only templates/indexer/networkpolicy.yaml)
assert_contains "indexer NetworkPolicy admits the renamed Job" "$out" "job-name: test-wazuh-indexer-securityadmin"
LONG_INDEXER=production-eu-central-1-wazuh-search-cluster
out=$(render_only templates/indexer/job.yaml --set indexer.fullnameOverride="$LONG_INDEXER")
long_job=$(awk '/^  name:/ {print $2; exit}' <<<"$out")
expect_success "long fullname: Job name is at most 57 characters" test "${#long_job}" -le 57
expect_success "long fullname: Job name keeps the -indexer-securityadmin suffix" test "${long_job%-indexer-securityadmin}" != "$long_job"
expect_success "long fullname: Job name is not the indexer StatefulSet name" test "$long_job" != "$LONG_INDEXER-indexer"
assert_eq "long fullname: Job pod labels match the Job name" "$(grep -c "job-name: $long_job\$" <<<"$out")" "2"
out=$(render_only templates/indexer/networkpolicy.yaml --set indexer.fullnameOverride="$LONG_INDEXER")
assert_contains "long fullname: indexer NetworkPolicy selects the Job by its name" "$out" "job-name: $long_job"

# --- API certificate and Gateway (wazuh.api) ------------------------------------
echo "== wazuh.api disabled (default): no API certificate, mount or Gateway resource =="
API_CERT=templates/certs/api/certificate.yaml
API_HTTPROUTE=templates/manager/api/httproute.yaml
API_LISTENERSET=templates/manager/api/listenerset.yaml
API_BACKENDTLS=templates/manager/api/backendtlspolicy.yaml
API_EDGE_CERT=templates/manager/api/certificate.yaml
expect_failure "no API Certificate by default" render_only "$API_CERT"
expect_failure "no API HTTPRoute by default" render_only "$API_HTTPROUTE"
expect_failure "no API BackendTLSPolicy by default" render_only "$API_BACKENDTLS"
out=$(render_only "$MASTER_STS")
assert_not_contains "master does not mount api-tls by default" "$out" "name: api-certs"

echo "== wazuh.api.certificate.enabled: chart CA issues api-tls, mounted over the image's file =="
cert_args=(--set wazuh.api.certificate.enabled=true --set wazuh.api.certificate.dnsNames[0]=api.internal.example)
out=$(render_only "$API_CERT" "${cert_args[@]}")
assert_contains "Certificate secret is api-tls" "$out" "secretName: api-tls"
assert_contains "Certificate carries the master Service name" "$out" '- "test-wazuh.default.svc.cluster.local"'
assert_contains "Certificate carries the extra dnsName" "$out" '- "api.internal.example"'
assert_contains "Certificate is signed by the chart CA issuer" "$out" "name: test-wazuh-ca-issuer"
out=$(render_only "$MASTER_STS" "${cert_args[@]}")
assert_contains "the master mounts api-tls for apid" "$out" "secretName: api-tls"
assert_contains "the init container installs apid from api-tls" "$out" "mountPath: /certs-api"
out=$(render_only "$WORKER_STS" "${cert_args[@]}")
assert_not_contains "workers do not serve the API certificate" "$out" "api-tls"
expect_failure "chart CA issuer needs certificates.enabled" render_only "$API_CERT" "${cert_args[@]}" --set certificates.enabled=false
out=$(render_only "$API_CERT" "${cert_args[@]}" --set certificates.enabled=false --set wazuh.api.certificate.issuerRef.name=le --set wazuh.api.certificate.issuerRef.kind=ClusterIssuer)
assert_contains "a custom issuerRef works without the chart CA" "$out" "kind: ClusterIssuer"

echo "== wazuh.api.gateway: HTTPRoute + BackendTLSPolicy, certificate implied =="
expect_failure "gateway without parentRef.name must fail" render --set wazuh.api.gateway.enabled=true --set wazuh.api.gateway.backendTLS.caCertificateRef.name=ca
expect_failure "gateway without a CA ConfigMap or System CAs must fail" render --set wazuh.api.gateway.enabled=true --set wazuh.api.gateway.parentRef.name=my-gw
api_gw_args=(--set wazuh.api.gateway.enabled=true --set wazuh.api.gateway.parentRef.name=my-gw --set wazuh.api.gateway.host=wazuh-api.example.com --set wazuh.api.gateway.backendTLS.caCertificateRef.name=wazuh-ca)
out=$(render_only "$API_CERT" "${api_gw_args[@]}")
assert_contains "gateway implies the API certificate, with the gateway host as a SAN" "$out" '- "wazuh-api.example.com"'
out=$(render_only "$API_LISTENERSET" "${api_gw_args[@]}")
assert_contains "ListenerSet listens for the API host over HTTP" "$out" "protocol: HTTP"
out=$(render_only "$API_HTTPROUTE" "${api_gw_args[@]}")
assert_contains "HTTPRoute attaches to the ListenerSet" "$out" "kind: ListenerSet"
assert_contains "HTTPRoute targets the master Service on the API port" "$out" "port: 55000"
out=$(render_only "$API_BACKENDTLS" "${api_gw_args[@]}")
assert_contains "BackendTLSPolicy validates the Gateway host" "$out" 'hostname: "wazuh-api.example.com"'
assert_contains "BackendTLSPolicy references the CA ConfigMap" "$out" "name: wazuh-ca"
out=$(render_only "$API_HTTPROUTE" "${api_gw_args[@]}" --set wazuh.api.gateway.listenerSet.enabled=false)
assert_contains "direct attachment targets the Gateway" "$out" "kind: Gateway"
expect_failure "direct attachment renders no ListenerSet" render_only "$API_LISTENERSET" "${api_gw_args[@]}" --set wazuh.api.gateway.listenerSet.enabled=false

echo "== wazuh.api.gateway with a public issuer: System CAs, edge TLS =="
api_pub_args=(--set wazuh.api.gateway.enabled=true --set wazuh.api.gateway.parentRef.name=my-gw --set wazuh.api.gateway.host=wazuh-api.example.com --set wazuh.api.gateway.backendTLS.wellKnownCACertificates=System --set wazuh.api.certificate.issuerRef.name=le --set wazuh.api.certificate.issuerRef.kind=ClusterIssuer --set wazuh.api.gateway.tls.enabled=true --set wazuh.api.gateway.tls.issuerRef.name=le)
out=$(render_only "$API_BACKENDTLS" "${api_pub_args[@]}")
assert_contains "BackendTLSPolicy validates the gateway host" "$out" 'hostname: "wazuh-api.example.com"'
assert_contains "BackendTLSPolicy uses the system CAs" "$out" "wellKnownCACertificates: System"
assert_not_contains "no CA ConfigMap with System CAs" "$out" "caCertificateRefs"
out=$(render_only "$API_BACKENDTLS" "${api_pub_args[@]}" --set 'wazuh.api.gateway.backendTLS.options.kgateway\.dev/min-tls-version=1.3')
assert_contains "backendTLS.options are rendered as spec.options" "$out" 'kgateway.dev/min-tls-version: "1.3"'
out=$(render_only "$API_BACKENDTLS" "${api_pub_args[@]}")
assert_not_contains "no options block by default" "$out" "options:"
out=$(render_only "$API_LISTENERSET" "${api_pub_args[@]}")
assert_contains "edge TLS listener on 443" "$out" "port: 443"
assert_contains "edge TLS secret defaults to <fullname>-api-letsencrypt" "$out" "name: test-wazuh-api-letsencrypt"
out=$(render_only "$API_EDGE_CERT" "${api_pub_args[@]}")
assert_contains "edge Certificate for the API host" "$out" '- "wazuh-api.example.com"'
expect_failure "edge TLS without an issuer must fail" render_only "$API_EDGE_CERT" "${api_pub_args[@]}" --set wazuh.api.gateway.tls.issuerRef.name=

echo "== public CA: serviceNames=false keeps the in-cluster names off the certificate =="
pub_cert_args=("${api_pub_args[@]}" --set wazuh.api.certificate.serviceNames=false --set wazuh.api.certificate.dnsNames[0]=api.example.net)
out=$(render_only "$API_CERT" "${pub_cert_args[@]}")
assert_contains "CN is the gateway host" "$out" 'commonName: "wazuh-api.example.com"'
assert_contains "extra public name is kept" "$out" '- "api.example.net"'
assert_not_contains "no Service name SAN" "$out" "test-wazuh.default.svc"
assert_not_contains "no fullname SAN" "$out" '- "test-wazuh"'
expect_failure "serviceNames=false without any public name must fail" render_only "$API_CERT" --set wazuh.api.certificate.enabled=true --set wazuh.api.certificate.serviceNames=false --set wazuh.api.certificate.issuerRef.name=le
out=$(render_only "$API_BACKENDTLS" "${api_gw_args[@]}" --set wazuh.api.certificate.serviceNames=false --set wazuh.api.endpoint.host=wazuh-api.example.com)
assert_contains "caCertificateRef mode works without Service names (Gateway host is validated)" "$out" 'hostname: "wazuh-api.example.com"'

echo "== the dashboard and the agents call an endpoint the API certificate matches =="
DASHBOARD_CONFIG=templates/dashboard/configmap.yaml
DASHBOARD_DEPLOYMENT=templates/dashboard/deployment.yaml
AGENT_DS=templates/agent/daemonset.yaml
AGENT_NETPOL=templates/agent/networkpolicy.yaml
DASHBOARD_NETPOL=templates/dashboard/networkpolicy.yaml
# Egress ports open to any destination, and those open to the master pods only.
open_ports() { yq '[.spec.egress[] | select(has("to") | not) | .ports[].port] | join(" ")'; }
master_ports() { yq '[.spec.egress[] | select(.to[0].podSelector.matchLabels."node-type" == "master") | .ports[].port] | join(" ")'; }
api_host() { yq '.data."opensearch_dashboards.yml"' | yq '."wazuh_core.hosts".default | .url + ":" + (.port | tostring)'; }
api_ca() { yq -o=json -I=0 '.spec.template.spec.volumes[] | select(.name == "api-ca") | del(.name) | del(.secret.defaultMode)'; }
agent_env() { NAME="$1" yq '.spec.template.spec.containers[0].env[] | select(.name == strenv(NAME)) | .value'; }
manager_ca='{"secret":{"secretName":"test-wazuh-manager-tls","items":[{"key":"ca.crt","path":"ca.crt"}]}}'
api_tls_ca='{"secret":{"secretName":"api-tls","items":[{"key":"ca.crt","path":"ca.crt"}]}}'
endpoint_ca='{"configMap":{"name":"edge-ca","items":[{"key":"ca.crt","path":"ca.crt"}]}}'
assert_eq "default: the dashboard calls the master Service" "$(render_only "$DASHBOARD_CONFIG" | api_host)" "https://test-wazuh:55000"
assert_eq "default: the dashboard trusts the manager certificate's CA, without its key" "$(render_only "$DASHBOARD_DEPLOYMENT" | api_ca)" "$manager_ca"
assert_eq "default: so do the agents" "$(render_only "$AGENT_DS" --set agent.enabled=true | api_ca)" "$manager_ca"
assert_eq "the dashboard trusts the CA of the API certificate" "$(render_only "$DASHBOARD_DEPLOYMENT" "${cert_args[@]}" | api_ca)" "$api_tls_ca"
assert_eq "so do the agents" "$(render_only "$AGENT_DS" --set agent.enabled=true "${cert_args[@]}" | api_ca)" "$api_tls_ca"
assert_eq "public CA: the dashboard calls the Gateway host" "$(render_only "$DASHBOARD_CONFIG" "${pub_cert_args[@]}" | api_host)" "https://wazuh-api.example.com:443"
out=$(render_only "$DASHBOARD_DEPLOYMENT" "${pub_cert_args[@]}")
assert_eq "public CA: no private CA is mounted" "$(api_ca <<<"$out")" ""
assert_contains "public CA: the dashboard still verifies, with the system CAs" "$out" '/etc/pki/tls/certs/ca-bundle.crt "$conf/certs/manager-ca.pem"'
assert_contains "public CA: the dashboard may reach the Gateway" "$(render_only templates/dashboard/networkpolicy.yaml "${pub_cert_args[@]}")" "port: 443"
out=$(render_only "$AGENT_DS" --set agent.enabled=true "${pub_cert_args[@]}")
assert_eq "public CA: the agents call the Gateway host" "$(agent_env API_URL <<<"$out")" "https://wazuh-api.example.com:443"
assert_eq "public CA: the agents use the system CAs" "$(agent_env API_CA_FILE <<<"$out")" ""
assert_contains "public CA: the agents may reach the Gateway" "$(render_only templates/agent/networkpolicy.yaml --set agent.enabled=true "${pub_cert_args[@]}")" "port: 443"
no_edge_args=("${pub_cert_args[@]}" --set wazuh.api.gateway.listenerSet.enabled=false)
expect_failure "public CA without a chart-managed HTTPS listener needs wazuh.api.endpoint.host" render "${no_edge_args[@]}"
expect_failure "a chart-managed HTTP listener is no endpoint either" render "${pub_cert_args[@]}" --set wazuh.api.gateway.tls.enabled=false
endpoint_args=("${no_edge_args[@]}" --set wazuh.api.endpoint.host=api.example.net --set wazuh.api.endpoint.caCertificateRef.name=edge-ca)
assert_eq "endpoint.host: the API port of the master Service by default" "$(render_only "$DASHBOARD_CONFIG" "${endpoint_args[@]}" | api_host)" "https://api.example.net:55000"
assert_eq "endpoint.port overrides it" "$(render_only "$DASHBOARD_CONFIG" "${endpoint_args[@]}" --set wazuh.api.endpoint.port=8443 | api_host)" "https://api.example.net:8443"
assert_eq "endpoint.host set to the Gateway host: port 443" "$(render_only "$DASHBOARD_CONFIG" "${no_edge_args[@]}" --set wazuh.api.endpoint.host=wazuh-api.example.com | api_host)" "https://wazuh-api.example.com:443"
assert_eq "endpoint.caCertificateRef: the dashboard trusts it" "$(render_only "$DASHBOARD_DEPLOYMENT" "${endpoint_args[@]}" | api_ca)" "$endpoint_ca"
assert_eq "endpoint.caCertificateRef: the agents trust it" "$(render_only "$AGENT_DS" --set agent.enabled=true "${endpoint_args[@]}" | api_ca)" "$endpoint_ca"
assert_eq "endpoint.port: the agents may reach it" "$(render_only "$AGENT_NETPOL" --set agent.enabled=true "${endpoint_args[@]}" --set wazuh.api.endpoint.port=8443 | open_ports)" "8443"
assert_eq "endpoint.port: so may the dashboard" "$(render_only "$DASHBOARD_NETPOL" "${endpoint_args[@]}" --set wazuh.api.endpoint.port=8443 | open_ports)" "8443"
join_args=(--set agent.enabled=true --set agent.joinManager.managerHost=m.example --set-string agent.joinManager.apiPort=9443)
out=$(render_only "$AGENT_NETPOL" "${join_args[@]}")
assert_eq "joinManager.managerHost next to the bundled manager: its port is open" "$(open_ports <<<"$out")" "9443"
assert_eq "joinManager.managerHost: the master pods stay reachable" "$(master_ports <<<"$out")" "55000"
# The API Service port differs from the pod port: a NetworkPolicy sees the pod port.
svc_port_args=(--set agent.enabled=true --set-json 'wazuh.master.service.ports=[{"name":"api","protocol":"TCP","port":443,"targetPort":55000}]')
assert_eq "remapped Service port: the agents call the Service port" "$(render_only "$AGENT_DS" "${svc_port_args[@]}" | agent_env API_URL)" "https://test-wazuh.default.svc:443"
out=$(render_only "$AGENT_NETPOL" "${svc_port_args[@]}")
assert_eq "remapped Service port: the agent policy opens the pod port" "$(master_ports <<<"$out")" "55000"
assert_eq "remapped Service port: and no port to other destinations" "$(open_ports <<<"$out")" ""
assert_eq "remapped Service port: the dashboard policy opens the pod port" "$(render_only "$DASHBOARD_NETPOL" "${svc_port_args[@]}" | master_ports)" "55000"

echo "== external indexer: one URL for the managers and the dashboard =="
for host in https://idx.example.com idx.example.com https://idx.example.com/; do
  ext_args=(--set indexer.enabled=false --set externalIndexer.enabled=true --set "externalIndexer.host=$host")
  want=https://idx.example.com:9200
  out=$(render_only templates/manager/configmap.yaml "${ext_args[@]}")
  for role in master worker; do
    assert_contains "$host: $role.conf" "$(yq ".data.\"$role.conf\"" <<<"$out")" "<host>$want</host>"
  done
  for sts in "$MASTER_STS" "$WORKER_STS"; do
    assert_eq "$host: WAZUH_INDEXER_HOSTS in $sts" "$(render_only "$sts" "${ext_args[@]}" | agent_env WAZUH_INDEXER_HOSTS)" "$want"
  done
  assert_eq "$host: opensearch.hosts" "$(render_only "$DASHBOARD_CONFIG" "${ext_args[@]}" | yq '.data."opensearch_dashboards.yml"' | yq '."opensearch.hosts"')" "$want"
done
expect_failure "no indexer at all fails" render --set indexer.enabled=false

echo "== Gateway peers on the master NetworkPolicy =="
MASTER_NETPOL=templates/manager/master/networkpolicy.yaml
out=$(render_only "$MASTER_NETPOL")
assert_not_contains "no Gateway rule without the Gateway" "$out" "Gateway data plane"
out=$(render_only "$MASTER_NETPOL" "${api_gw_args[@]}")
assert_contains "Gateway enabled opens the API port" "$out" "Gateway data plane"
out=$(render_only "$MASTER_NETPOL" "${api_gw_args[@]}" --set 'wazuh.api.gateway.networkPolicyFrom[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=gw-ns')
assert_contains "Gateway peers are rendered as from" "$out" "kubernetes.io/metadata.name: gw-ns"
# --set on a list index drops the other entries, so the Service ports come from a values file.
cat >/tmp/wazuh-render-test-api-ports.yaml <<'EOF'
wazuh:
  master:
    service:
      ports:
        - name: registration
          protocol: TCP
          port: 1515
          targetPort: 1515
        - name: api
          protocol: TCP
          port: 443
          targetPort: 55000
EOF
port_args=("${api_gw_args[@]}" -f /tmp/wazuh-render-test-api-ports.yaml)
out=$(render_only "$API_HTTPROUTE" "${port_args[@]}")
assert_contains "HTTPRoute targets the Service port" "$out" "port: 443"
out=$(render_only "$MASTER_NETPOL" "${port_args[@]}" | grep -A3 'Gateway data plane')
assert_contains "NetworkPolicy opens the pod port behind the Service" "$out" "port: 55000"
assert_not_contains "NetworkPolicy does not open the Service port" "$out" "port: 443"

echo "== --reuse-values from a chart without wazuh.api: absent reads as off =="
expect_success "render with wazuh.api=null" render --set wazuh.api=null
expect_failure "no API Certificate with wazuh.api=null" render_only "$API_CERT" --set wazuh.api=null
expect_failure "no API HTTPRoute with wazuh.api=null" render_only "$API_HTTPROUTE" --set wazuh.api=null
out=$(render_only "$MASTER_STS" --set wazuh.api=null)
assert_not_contains "master does not mount api-tls with wazuh.api=null" "$out" "name: api-certs"
out=$(render_only "$MASTER_NETPOL" --set wazuh.api=null)
assert_not_contains "no Gateway rule with wazuh.api=null" "$out" "Gateway data plane"

echo "== Wazuh 5.0: credentials are required, never defaulted or generated =="
CREDS=templates/secret-credentials.yaml
expect_failure "no credentials: the render fails" helm template "$RELEASE" "$CHART_DIR"
out=$(helm template "$RELEASE" "$CHART_DIR" 2>&1)
assert_contains "the failure names the missing credentials value" "$out" "is required (or set credentials.existingSecret"
out=$(render_only "$CREDS")
for key in WAZUH_INDEXER_ADMIN_PASSWORD WAZUH_INDEXER_KIBANASERVER_PASSWORD WAZUH_INDEXER_MANAGER_PASSWORD \
           WAZUH_MANAGER_API_PASSWORD WAZUH_MANAGER_WUI_PASSWORD WAZUH_ENROLLMENT_PASSWORD WAZUH_CLUSTER_KEY; do
  assert_contains "credentials Secret carries $key" "$out" "$key:"
done
expect_failure "existingSecret: no chart-managed credentials Secret" render_only "$CREDS" --set credentials.existingSecret=mine
out=$(render_only "$MASTER_STS" --set credentials.existingSecret=mine)
assert_contains "existingSecret: the managers read it" "$out" "name: \"mine\""
expect_failure "a cluster key of the wrong length fails" render --set credentials.clusterKey=short
expect_failure "an API password without a digit fails" render --set credentials.apiPassword=NoDigitsAtAllHere
expect_failure "an API password under 12 characters fails" render --set credentials.apiDashboardPassword=Short1
expect_failure "an indexer password without a special character fails" render --set credentials.indexerManagerPassword=NoSpecialChar123
expect_failure "an indexer password without an uppercase letter fails" render --set credentials.indexerAdminPassword=lower-case-123
out=$(helm template "$RELEASE" "$CHART_DIR" -f "$SCRIPT_DIR/credentials-values.yaml" --set credentials.indexerDashboardPassword=NoSpecialChar123 2>&1)
assert_contains "the password failure names the value and the rule" "$out" "credentials.indexerDashboardPassword: Wazuh 5.0 needs 12 to 64 characters"
expect_failure "syslog_enable fails: 5.0 has no manager syslog listener" render --set wazuh.syslog_enable=true
expect_failure "indexer.config.internalUsers fails with 5.0" render --set indexer.config.internalUsers=x

expect_failure "an API password without a symbol fails (the manager applies the indexer policy)" render --set credentials.apiPassword=NoSymbolsHere123
expect_failure "a password with a character outside the 5.0 alphabet fails" render --set 'credentials.indexerAdminPassword=Str0ng!Pass#2026'
expect_failure "a password under 12 characters fails" render --set credentials.indexerAdminPassword=Aa1.short
expect_failure "a password over 64 characters fails" render --set credentials.apiPassword=Aa1-$(printf 'x%.0s' $(seq 1 62))
out=$(render_only "$CREDS" --set wazuh.manager.enrollmentPassword=false --set credentials.enrollmentPassword=null)
assert_not_contains "no enrollment password needed without password enrollment" "$out" "WAZUH_ENROLLMENT_PASSWORD"
expect_failure "an enrollment password of 15 bytes fails" render --set credentials.enrollmentPassword=123456789012abc
out=$(render --set credentials.enrollmentPassword=123456789012abc 2>&1)
assert_contains "the enrollment password failure names the value and the rule" "$out" "credentials.enrollmentPassword: Wazuh 5.0 needs at least 16 bytes"
expect_success "an enrollment password of 16 bytes is accepted, without the API password rules" render --set credentials.enrollmentPassword=1234567890123abc
expect_success "the length counts bytes, not characters" render --set credentials.enrollmentPassword=éééééééé
expect_success "a short enrollment password is ignored without password enrollment" render --set wazuh.manager.enrollmentPassword=false --set credentials.enrollmentPassword=short
expect_success "existingSecret: the enrollment password value is not checked" render --set credentials.existingSecret=mine --set credentials.enrollmentPassword=short
expect_failure "runAsUser on the indexer fails: 5.0 starts as root" render --set indexer.securityContext.runAsUser=1000
expect_failure "runAsNonRoot on the dashboard fails" render --set dashboard.securityContext.runAsNonRoot=true
expect_failure "runAsUser on a manager fails" render --set wazuh.master.securityContext.runAsUser=101
expect_success "runAsUser 0 is accepted" render --set indexer.securityContext.runAsUser=0

echo "== Wazuh 5.0: probes, certificate checks and startup =="
expect_success "autoreload renders (checksums point at existing templates)" render --set autoreload.enabled=true
out=$(render_only templates/dashboard/deployment.yaml --set dashboard.enable_ssl=true)
assert_contains "enable_ssl: probes use HTTPS" "$out" "scheme: HTTPS"
out=$(render_only templates/dashboard/deployment.yaml)
assert_not_contains "plain HTTP probes by default" "$out" "scheme: HTTPS"
assert_contains "the dashboard has a startup probe for its first saved-objects import" "$out" "startupProbe:"
assert_contains "the startup probe allows 30 minutes" "$out" "failureThreshold: 180"
out=$(render_only "$MASTER_STS" --set global.dualStack.enabled=true)
assert_contains "dual stack: the entrypoint binds the listeners to ::" "$out" 'name: WAZUH_REMOTE_BIND_ADDR
              value: "::"'
out=$(render_only templates/indexer/networkpolicy.yaml --set indexer.networkPolicy.enabled=true)
assert_contains "the indexer may reach 443 for threat-intelligence content" "$out" "port: 443"
out=$(render_only templates/indexer/statefulset.yaml)
assert_contains "the indexer init checks the node certificate against its CA" "$out" "openssl verify -CAfile /certs-node/ca.crt"
out=$(render_only "$MASTER_STS")
assert_contains "the manager init checks its certificate against its CA" "$out" "openssl verify -CAfile /certs-raw/ca.crt"
assert_contains "authd.pass is not world-readable" "$out" "defaultMode: 0400"
assert_contains "the init container installs authd.pass readable by authd (root:wazuh-manager 0640)" "$out" "install -o 0 -g 101 -m 0640 /authd/authd.pass /pvc-etc/authd.pass"
assert_not_contains "authd.pass is not copied through /wazuh-config-mount (keeps the Secret's 0400)" "$out" "/wazuh-config-mount/etc/authd.pass"
out=$(render_only templates/indexer/job.yaml)
assert_contains "securityadmin fails clearly when the indexer never comes up" "$out" "did not come up in 10 minutes"

echo "== Wazuh 5.0: manager configuration and StatefulSets =="
out=$(render_only "$MANAGER_CONFIGMAP")
assert_contains "master.conf is a 5.0 <wazuh_config>" "$out" "<wazuh_config>"
assert_contains "the 5.0 agent listener is on 1517" "$out" "<port>1517</port>"
assert_contains "master node_type" "$out" "<node_type>master</node_type>"
assert_contains "worker node_type" "$out" "<node_type>worker</node_type>"
assert_not_contains "no 4.x <ossec_config>" "$out" "<ossec_config>"
for sts in "$MASTER_STS" "$WORKER_STS"; do
  out=$(render_only "$sts")
  assert_contains "$sts mounts /etc/wazuh-manager" "$out" "mountPath: /etc/wazuh-manager"
  assert_contains "$sts has the init container" "$out" "name: init-manager"
  assert_not_contains "$sts sets no fsGroup" "$out" "fsGroup"
done
out=$(render_only "$MASTER_STS")
assert_contains "the master gets the API password" "$out" "key: WAZUH_MANAGER_API_PASSWORD"
out=$(render_only "$WORKER_STS")
assert_not_contains "workers do not get the API passwords" "$out" "WAZUH_MANAGER_API_PASSWORD"

# remoted runs as wazuh-manager and writes merged.mg into each group directory: a copy through
# /wazuh-config-mount is made by root and ends in "merged.mg ... Permission denied".
for sts in "$MASTER_STS" "$WORKER_STS"; do
  out=$(render_only "$sts")
  init=$(yq '.spec.template.spec.initContainers[] | select(.name == "init-manager")' <<<"$out")
  assert_contains "$sts: the init container creates the group directory as wazuh-manager 0770" "$init" \
    'install -d -o 101 -g 101 -m 0770 "/pvc-etc/shared/example"'
  assert_contains "$sts: the init container installs agent.conf as wazuh-manager 0660" "$init" \
    'install -o 101 -g 101 -m 0660 "/chart-conf/example-agent.conf" "/pvc-etc/shared/example/agent.conf"'
  assert_eq "$sts: the init container reads the group files from the manager ConfigMap" \
    "$(yq '.volumeMounts[] | select(.mountPath == "/chart-conf") | .name' <<<"$init")" "config"
  assert_not_contains "$sts: group files are not copied through /wazuh-config-mount" "$out" "/wazuh-config-mount/etc/shared"
done
groups='wazuh.agentGroupConf=[{"name":"linux","agent":"<agent_config/>"},{"name":"db.prod_1","agent":""}]'
out=$(render_only "$MASTER_STS" --set-json "$groups")
assert_contains "every group of wazuh.agentGroupConf gets its directory" "$out" 'install -d -o 101 -g 101 -m 0770 "/pvc-etc/shared/db.prod_1"'
assert_not_contains "a group dropped from the values is no longer installed" "$out" "/pvc-etc/shared/example"
out=$(render_only "$MANAGER_CONFIGMAP" --set-json "$groups")
assert_eq "the manager ConfigMap carries each group's agent.conf" "$(yq '.data."linux-agent.conf"' <<<"$out")" "<agent_config/>"
out=$(render_only "$MASTER_STS" --set-json 'wazuh.agentGroupConf=[]')
assert_not_contains "without groups the init container does not mount the ConfigMap" "$out" "/chart-conf"
expect_failure "a group name that is not a plain file name fails" render --set-json 'wazuh.agentGroupConf=[{"name":"a b","agent":""}]'
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  image=$(render_only "$MASTER_STS" | awk '/image: .*wazuh-manager/{gsub(/"/,"",$2); print $2; exit}')
  tmp=$(mktemp -d)
  for role in master worker; do
    render_only "$MANAGER_CONFIGMAP" | yq ".data.\"$role.conf\"" \
      | sed 's|<key></key>|<key>TestOnlyClusterKey00000000000000</key>|' > "$tmp/$role.conf"
  done
  if out=$(docker run --rm -v "$tmp:/conf:ro" --entrypoint sh "$image" -c \
      'for f in /conf/master.conf /conf/worker.conf; do /var/wazuh-manager/bin/wazuh-manager-conf -H /var/wazuh-manager --skip-file-checks -f $f validate || exit 1; done' 2>&1); then
    echo "PASS: $image validates the rendered master and worker configuration"; pass=$((pass + 1))
  else
    echo "FAIL: $image rejects the rendered configuration: $out"; fail=$((fail + 1))
  fi
  rm -rf "$tmp"
else
  echo "SKIP: docker not available, wazuh-manager-conf validate not run"
fi

echo "== Wazuh 5.0: indexer security configuration =="
out=$(render_only "$INDEXER_SECURITYCONFIG")
assert_not_contains "the chart does not ship internal_users.yml" "$out" "internal_users.yml"
assert_contains "wazuh-manager is mapped to wazuh_manager" "$out" '- "wazuh-manager"'
assert_contains "kibanaserver is mapped to dashboard_server" "$out" "dashboard_server:"
assert_contains "the 5.0 roles.yml defines wazuh_manager" "$out" "wazuh_manager:"
out=$(render_only templates/indexer/statefulset.yaml)
assert_contains "the indexer has the init container" "$out" "name: init-indexer"
assert_contains "the indexer gets NODES_DN" "$out" "name: NODES_DN"
assert_contains "the indexer gets the wazuh-manager password" "$out" "key: WAZUH_INDEXER_MANAGER_PASSWORD"
out=$(render_only templates/indexer/job.yaml)
assert_contains "securityadmin uses the 5.0 tool path" "$out" "plugins/wazuh-indexer-security/tools/securityadmin.sh"
assert_not_contains "securityadmin never applies internal users" "$out" "internalusers"

out=$(render_only templates/indexer/statefulset.yaml)
assert_contains "a configuration change rolls the indexer without autoreload" "$out" "checksum/configmap:"
assert_contains "a security configuration change rolls the indexer" "$out" "checksum/securityconfig:"
assert_contains "the indexer is ready only when its security plugin is UP" "$out" "_plugins/_security/health"

echo "== Wazuh 5.0: dashboard =="
out=$(render_only templates/dashboard/configmap.yaml)
assert_contains "the dashboard calls the API as wazuh-internal-client" "$out" "username: wazuh-internal-client"
assert_contains "wazuh_core.hosts is configured" "$out" "wazuh_core.hosts:"
out=$(render_only templates/dashboard/deployment.yaml)
assert_contains "the dashboard gets the wazuh-internal-client password" "$out" "key: WAZUH_MANAGER_WUI_PASSWORD"
assert_contains "the dashboard has the init container" "$out" "name: init-dashboard"

echo "== Wazuh 5.0: no 4.x paths left =="
# The agent DaemonSet (agent.enabled) installs under /var/ossec by design.
out=$(render --set agent.enabled=false)
assert_not_contains "no server component references /var/ossec" "$out" "/var/ossec"
assert_not_contains "no server component references filebeat" "$out" "filebeat"

echo "== Wazuh 5.0 agent DaemonSet =="
out=$(render)
assert_not_contains "the agent is off by default" "$out" "name: test-wazuh-agent"
out=$(render_only templates/agent/daemonset.yaml --set agent.enabled=true)
assert_contains "the agent runs the official 5.0 image" "$out" "image: wazuh/wazuh-agent:5.0.0"
assert_contains "the agent runs the chart's entrypoint" "$out" '"/agent-config/agent.sh"'
assert_contains "the agent is named after the node" "$out" 'value: "$(K8S_NODE_NAME)"'
assert_contains "the agent prefixes the node name" "$(render_only templates/agent/daemonset.yaml --set agent.enabled=true --set agent.namePrefix=k8s-)" 'value: "k8s-$(K8S_NODE_NAME)"'
assert_contains "tokens are minted on the master API" "$out" 'value: "https://test-wazuh.default.svc:55000"'
assert_contains "tokens send agents to the worker Service" "$out" 'value: "test-wazuh-manager-worker.default.svc"'
assert_contains "the API superuser password comes from the credentials Secret" "$out" "key: WAZUH_MANAGER_API_PASSWORD"
assert_contains "the agent identity lives on the node" "$out" "path: /var/lib/default-test-wazuh-agent"
assert_contains "the agent state hostPath is configurable" "$(render_only templates/agent/daemonset.yaml --set agent.enabled=true --set agent.stateHostPath=/srv/agent)" "path: /srv/agent"
assert_contains "the agent sees the node's processes" "$out" "hostPID: true"
assert_not_contains "the agent keeps the pod network by default" "$out" "hostNetwork: true"
assert_contains "the node is mounted read-only at /host" "$out" "mountPath: /host"
assert_contains "the node's dpkg database replaces the container's" "$out" "mountPath: /var/lib/dpkg"
assert_contains "the node's os-release replaces the container's" "$out" "mountPath: /etc/os-release"
assert_contains "the agent runs on every node" "$out" "operator: Exists"
out=$(render_only templates/agent/daemonset.yaml --set agent.enabled=true --set agent.hostNetwork=true)
assert_contains "agent.hostNetwork shares the node network" "$out" "hostNetwork: true"
assert_contains "agent.hostNetwork keeps cluster DNS" "$out" "dnsPolicy: ClusterFirstWithHostNet"
out=$(render_only templates/agent/configmap.yaml --set agent.enabled=true)
assert_contains "the agent config has the 5.0 endpoint placeholder" "$out" "<endpoint>MANAGER_ENDPOINT</endpoint>"
assert_contains "FIM watches node paths" "$out" "<directories>/host/etc,/host/usr/bin,/host/usr/sbin,/host/boot</directories>"
assert_eq "agent.localfiles is shipped as a list for the entrypoint" "$(yq '.data.localfiles' <<<"$out")" \
  "/host/var/log/auth.log
/host/var/log/syslog
/host/var/log/secure
/host/var/log/messages"
assert_contains "ossec.conf leaves the log files to the entrypoint" "$(yq '.data."ossec.conf"' <<<"$out")" "<!-- LOCALFILES -->"
assert_not_contains "no log file is configured before the node is known" "$(yq '.data."ossec.conf"' <<<"$out")" "<localfile>"
# One list for Debian- and RHEL-family nodes: the entrypoint configures the files that are on
# the node, so logcollector does not log "(1103): Could not open file" for the others.
agent_sh=$(yq '.data."agent.sh"' <<<"$out")
tmp=$(mktemp -d)
touch "$tmp/syslog"
printf '%s\n' "$tmp/syslog" "$tmp/secure" "$tmp/app-*.log" > "$tmp/localfiles"
blocks=$(
  log() { echo "agent.sh: $*"; }
  eval "$(sed -n '/^localfile_blocks() {$/,/^}$/p' <<<"$agent_sh")"
  localfile_blocks "$tmp/localfiles" 2>"$tmp/stderr"
)
assert_contains "a log file on the node is configured" "$blocks" "<location>$tmp/syslog</location>"
assert_not_contains "a log file missing on the node is left out" "$blocks" "<location>$tmp/secure</location>"
assert_contains "a wildcard pattern is passed on to the agent" "$blocks" "<location>$tmp/app-*.log</location>"
assert_eq "the skipped file is named in one log line" "$(cat "$tmp/stderr")" \
  "agent.sh: log files not on this node, not collected: $tmp/secure"
rm -rf "$tmp"
assert_contains "rootcheck is off" "$out" "<rootcheck>
        <disabled>yes</disabled>"
assert_contains "SCA is off by default" "$out" "<enabled>no</enabled>"
assert_contains "the entrypoint is shipped" "$out" "wazuh-agent-auth"
out=$(render_only templates/agent/networkpolicy.yaml --set agent.enabled=true)
assert_contains "agents may reach the master API" "$out" "port: 55000"
assert_contains "agents may reach the worker listener" "$out" "port: 1517"
assert_contains "the agent policy allows DNS" "$out" "port: 53"
out=$(render_only templates/manager/master/networkpolicy.yaml --set agent.enabled=true)
assert_contains "the master accepts agent pods" "$out" "app: test-wazuh-agent"
expect_failure "an external manager needs API credentials for the agent" render --set agent.enabled=true --set wazuh.enabled=false
expect_success "an external manager with an API Secret renders" render --set agent.enabled=true --set wazuh.enabled=false --set agent.apiCred.existingSecret=api --set agent.joinManager.managerHost=m.example --set agent.joinManager.workerHost=w.example

echo "== agent-only release: no server credentials, no server workloads =="
# Without credentials-values.yaml on purpose: the fixture would hide a required server credential.
agent_only() {
  helm template "$RELEASE" "$CHART_DIR" --set wazuh.enabled=false --set indexer.enabled=false --set dashboard.enabled=false \
    --set certificates.enabled=false --set agent.enabled=true --set agent.apiCred.existingSecret=api \
    --set agent.joinManager.managerHost=m.example --set agent.joinManager.workerHost=w.example "$@"
}
expect_success "an agent-only release renders without credentials" agent_only
out=$(agent_only)
assert_eq "it holds only the agent" "$(yq -N 'select(.kind) | .kind + "/" + .metadata.name' <<<"$out" | sort | paste -sd' ' -)" \
  "ConfigMap/test-wazuh-agent DaemonSet/test-wazuh-agent NetworkPolicy/test-wazuh-agent"
out=$(agent_only --show-only "$AGENT_DS")
assert_eq "external manager: the agents call its API" "$(agent_env API_URL <<<"$out")" "https://m.example:55000"
assert_eq "external manager: verified with the system CAs by default" "$(api_ca <<<"$out")" ""
out=$(agent_only --show-only "$AGENT_DS" --set agent.joinManager.caCertificateRef.name=edge-ca)
assert_eq "external manager: a trusted CA can be set" "$(api_ca <<<"$out")" "$endpoint_ca"
assert_eq "external manager: the entrypoint uses it" "$(agent_env API_CA_FILE <<<"$out")" "/api-ca/ca.crt"
assert_eq "external manager: its API and agent listener are open" "$(agent_only --show-only "$AGENT_NETPOL" | open_ports)" "55000 1517"
# wazuh.api.endpoint instead of agent.joinManager.managerHost: URL, CA and egress port follow it.
ao_endpoint_args=(--set agent.joinManager.managerHost= --set wazuh.api.endpoint.host=api.example.com --set wazuh.api.endpoint.port=443 --set wazuh.api.endpoint.caCertificateRef.name=edge-ca)
out=$(agent_only --show-only "$AGENT_DS" "${ao_endpoint_args[@]}")
assert_eq "agent-only with wazuh.api.endpoint: the agents call it" "$(agent_env API_URL <<<"$out")" "https://api.example.com:443"
assert_eq "agent-only with wazuh.api.endpoint: its CA is mounted" "$(api_ca <<<"$out")" "$endpoint_ca"
assert_eq "agent-only with wazuh.api.endpoint: the entrypoint uses it" "$(agent_env API_CA_FILE <<<"$out")" "/api-ca/ca.crt"
assert_eq "agent-only with wazuh.api.endpoint: its port is open, not 55000" "$(agent_only --show-only "$AGENT_NETPOL" "${ao_endpoint_args[@]}" | open_ports)" "443 1517"
out=$(agent_only --show-only "$AGENT_DS" "${ao_endpoint_args[@]}" --set wazuh.api.endpoint.caCertificateRef.name=)
assert_eq "agent-only with wazuh.api.endpoint: the system CAs without a CA" "$(api_ca <<<"$out")$(agent_env API_CA_FILE <<<"$out")" ""
# Both set: agent.joinManager.managerHost wins, and takes nothing from the endpoint.
ao_both_args=("${ao_endpoint_args[@]}" --set agent.joinManager.managerHost=m.example --set-string agent.joinManager.apiPort=9443)
out=$(agent_only --show-only "$AGENT_DS" "${ao_both_args[@]}")
assert_eq "joinManager.managerHost wins over wazuh.api.endpoint" "$(agent_env API_URL <<<"$out")" "https://m.example:9443"
assert_eq "joinManager.managerHost: the endpoint's CA is not used for it" "$(api_ca <<<"$out")" ""
assert_eq "joinManager.managerHost: its port is open, not the endpoint's" "$(agent_only --show-only "$AGENT_NETPOL" "${ao_both_args[@]}" | open_ports)" "9443 1517"
creds_for() { # <enabled component>: the credentials Secret of a release with only that component
  local args=() c
  for c in indexer dashboard wazuh; do args+=(--set "$c.enabled=$([ "$c" = "$1" ] && echo true || echo false)"); done
  render_only "$CREDS" "${args[@]}" --set externalIndexer.enabled=true | yq '.data | keys | sort | join(" ")'
}
assert_eq "indexer only: its three accounts" "$(creds_for indexer)" \
  "WAZUH_INDEXER_ADMIN_PASSWORD WAZUH_INDEXER_KIBANASERVER_PASSWORD WAZUH_INDEXER_MANAGER_PASSWORD"
assert_eq "dashboard only: its two accounts" "$(creds_for dashboard)" "WAZUH_INDEXER_KIBANASERVER_PASSWORD WAZUH_MANAGER_WUI_PASSWORD"
assert_eq "managers only: no indexer admin or dashboard account" "$(creds_for wazuh)" \
  "WAZUH_CLUSTER_KEY WAZUH_ENROLLMENT_PASSWORD WAZUH_INDEXER_MANAGER_PASSWORD WAZUH_MANAGER_API_PASSWORD WAZUH_MANAGER_WUI_PASSWORD"

echo "== agent entrypoint: API verification and replacing an existing agent =="
assert_not_contains "curl never skips certificate verification" "$(grep curl <<<"$agent_sh")" "-sSfk"
assert_not_contains "nor with the long option" "$agent_sh" "--insecure"
out=$(render_only "$AGENT_DS" --set agent.enabled=true)
assert_eq "replacing an existing agent is off by default" "$(agent_env REPLACE_DISCONNECTED_FOR <<<"$out")" ""
out=$(render_only "$AGENT_DS" --set agent.enabled=true --set agent.replaceExisting.enabled=true)
assert_eq "agent.replaceExisting waits 1h by default" "$(agent_env REPLACE_DISCONNECTED_FOR <<<"$out")" "1h"
for bad in 0s 0 1 1h30m ''; do
  expect_failure "agent.replaceExisting.disconnectedFor='$bad' fails" render --set agent.enabled=true \
    --set agent.replaceExisting.enabled=true --set-string "agent.replaceExisting.disconnectedFor=$bad"
done
# Runs the entrypoint's API functions with a curl that records its arguments. $1: agents the DELETE removes.
delete_agent() {
  local removed="$1" calls; calls=$(mktemp)
  (
    log() { :; }
    curl() {
      echo "$*" >>"$calls"
      case "$*" in
        *authenticate*) echo jwt ;;
        *DELETE*) echo "{\"data\": {\"affected_items\": [], \"total_affected_items\": $removed}, \"error\": 0}" ;;
        *) echo '{"data": {"affected_items": [{"id": "007"}], "total_affected_items": 1}}' ;;
      esac
    }
    API_URL=https://api API_USER=u API_PASSWORD=p API_CA_FILE=/api-ca/ca.crt AGENT_NAME=node-1 REPLACE_DISCONNECTED_FOR=1h
    for f in api_curl api_login delete_stale_agent; do eval "$(sed -n "/^$f() {\$/,/^}\$/p" <<<"$agent_sh")"; done
    delete_stale_agent
  )
  echo "rc=$?"; cat "$calls"; rm -f "$calls"
}
out=$(delete_agent 1)
assert_contains "a stale agent is replaced" "$out" "rc=0"
assert_contains "only disconnected agents are deleted, after the delay" "$out" "agents_list=007&status=disconnected,never_connected&older_than=1h"
assert_eq "every API call trusts only the given CA" "$(grep -c -- '--cacert /api-ca/ca.crt' <<<"$out")" "3"
assert_contains "an agent the manager kept is not reported as replaced" "$(delete_agent 0)" "rc=1"

MANAGER_LB=templates/manager/load-balancer.yaml
WORKER_NETPOL=templates/manager/worker/networkpolicy.yaml
# flat <command...>: output on one line, so an assertion can match consecutive lines.
flat() { "$@" | tr '\n' '|'; }

echo "== manager LoadBalancer routes by named backend port (port != targetPort) =="
# The manager LoadBalancer references the manager ports by NAME; the pod's containerPort
# (and the NetworkPolicy ingress) must therefore carry the real backend port (targetPort),
# not the Service-facing .port, or a remapped Service port would misroute the traffic.
remap_args=(--set-json 'wazuh.master.service.ports=[{"name":"registration","protocol":"TCP","port":1515,"targetPort":1515},{"name":"api","protocol":"TCP","port":443,"targetPort":55000}]')
out=$(flat render_only "$MASTER_STS" "${remap_args[@]}")
assert_contains "master container port 'api' uses the backend targetPort" "$out" \
  '- containerPort: 55000|              name: api|'
assert_not_contains "master container port 'api' is not the Service port 443" "$out" 'containerPort: 443'
out=$(flat render_only "$MASTER_NETPOL" "${remap_args[@]}")
assert_contains "master NetworkPolicy opens the backend port 55000, not the Service port" "$out" \
  '- protocol: TCP|          port: 55000|'
out=$(flat render_only "$MANAGER_LB" "${remap_args[@]}" --set wazuh.loadBalancer.enabled=true \
  --set-json 'wazuh.loadBalancer.ports=["api"]')
assert_contains "LoadBalancer exposes api on 443 but targets the named backend port" "$out" \
  '- name: api|      protocol: TCP|      port: 443|      targetPort: api|'

echo "== manager LoadBalancer keeps agent events reachable when workers are disabled =="
# In cluster mode agents-events lives on the workers only; single-node (no workers) the master
# serves agent events, so it must declare the named port for the LoadBalancer target to resolve.
out=$(render_only "$MASTER_STS")
assert_not_contains "cluster mode: the master does not declare agents-events (workers serve events)" \
  "$out" 'name: agents-events'
noworker_args=(--set wazuh.worker.enabled=false)
out=$(flat render_only "$MASTER_STS" "${noworker_args[@]}")
assert_contains "single-node: the master declares the agents-events container port" "$out" \
  '- containerPort: 1514|              name: agents-events|'
out=$(flat render_only "$MASTER_NETPOL" "${noworker_args[@]}")
assert_contains "single-node: the master NetworkPolicy allows agent events on 1514" "$out" \
  '- protocol: TCP|          port: 1514|'
out=$(flat render_only "$MANAGER_LB" "${noworker_args[@]}" --set wazuh.loadBalancer.enabled=true)
assert_contains "single-node: the LoadBalancer still routes agents-events (to the master)" "$out" \
  '- name: agents-events|      protocol: TCP|      port: 1514|      targetPort: agents-events|'

echo "== containerPort stays numeric when targetPort is a name or omitted =="
# targetPort may be a name or absent, but containerPort must always be numeric: a named or
# missing targetPort falls back to the Service .port (NetworkPolicy keeps the name, which is valid).
named_master_args=(--set-json 'wazuh.master.service.ports=[{"name":"api","protocol":"TCP","port":55000,"targetPort":"api"}]')
out=$(flat render_only "$MASTER_STS" "${named_master_args[@]}")
assert_contains "master named targetPort falls back to numeric .port on containerPort" "$out" \
  '- containerPort: 55000|              name: api|'
assert_not_contains "master containerPort is never a port name" "$out" 'containerPort: api'
out=$(flat render_only "$MASTER_NETPOL" "${named_master_args[@]}")
assert_contains "master NetworkPolicy keeps the named targetPort" "$out" \
  '- protocol: TCP|          port: api|'

omit_master_args=(--set-json 'wazuh.master.service.ports=[{"name":"registration","protocol":"TCP","port":1515}]')
out=$(flat render_only "$MASTER_STS" "${omit_master_args[@]}")
assert_contains "master omitted targetPort falls back to .port on containerPort" "$out" \
  '- containerPort: 1515|              name: registration|'
out=$(flat render_only "$MASTER_NETPOL" "${omit_master_args[@]}")
assert_contains "master NetworkPolicy omitted targetPort falls back to .port" "$out" \
  '- protocol: TCP|          port: 1515|'

named_worker_args=(--set-json 'wazuh.worker.service.ports=[{"name":"agents-events","protocol":"TCP","port":1514,"targetPort":"agents-events"}]')
out=$(flat render_only "$WORKER_STS" "${named_worker_args[@]}")
assert_contains "worker named targetPort falls back to numeric .port on containerPort" "$out" \
  '- containerPort: 1514|              name: agents-events|'
assert_not_contains "worker containerPort is never a port name" "$out" 'containerPort: agents-events'
out=$(flat render_only "$WORKER_NETPOL" "${named_worker_args[@]}")
assert_contains "worker NetworkPolicy keeps the named targetPort" "$out" \
  '- protocol: TCP|          port: agents-events|'

omit_worker_args=(--set-json 'wazuh.worker.service.ports=[{"name":"agents-events","protocol":"TCP","port":1514}]')
out=$(flat render_only "$WORKER_STS" "${omit_worker_args[@]}")
assert_contains "worker omitted targetPort falls back to .port on containerPort" "$out" \
  '- containerPort: 1514|              name: agents-events|'
out=$(flat render_only "$WORKER_NETPOL" "${omit_worker_args[@]}")
assert_contains "worker NetworkPolicy omitted targetPort falls back to .port" "$out" \
  '- protocol: TCP|          port: 1514|'

echo
echo "==================================="
echo "PASS: $pass  FAIL: $fail"
[ "$fail" -eq 0 ]
