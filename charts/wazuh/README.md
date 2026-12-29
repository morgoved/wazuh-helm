# wazuh

![Version: 2.5.6](https://img.shields.io/badge/Version-2.5.6-informational?style=flat-square) ![Type: application](https://img.shields.io/badge/Type-application-informational?style=flat-square) ![AppVersion: 4.14.11](https://img.shields.io/badge/AppVersion-4.14.11-informational?style=flat-square)
[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/wazuh-helm-morgoved)](https://artifacthub.io/packages/search?repo=wazuh-helm-morgoved)
## Introduction

Wazuh is a free and open source security platform that unifies XDR and SIEM protection for endpoints and cloud workloads.

**Homepage:** <https://wazuh.com/>

## Maintainers

| Name      | Email                            | Url                            |
| --------- | -------------------------------- | ------------------------------ |
| Morgoved  | <morgyes@gmail.com>              | <https://github.com/morgoved>  |
| Kaslie    | <jinyi_lie@yahoo.com>            | <https://github.com/Kaslie>    |
| ShorMario |                                  | <https://github.com/ShorMario> |
| Dani      | <andre.gomes@promptlyhealth.com> | <https://github.com/Ca-moes>   |
| TrueDru   |                                  | <https://github.com/TrueDru>   |
| 71g3pf4c3 |                                  | <https://github.com/71g3pf4c3> |

## Source Code

- <https://github.com/morgoved/wazuh-helm>

## Prerequisites

- Kubernetes 1.23+
- Helm 3.8.0+
- PV provisioner support in the underlying infrastructure

## Get Helm Repository Info

```shell
helm repo add wazuh-helm https://morgoved.github.io/wazuh-helm/
helm repo update
```

## Install Helm Chart

```shell
helm install [RELEASE_NAME] wazuh-helm/wazuh
```

### Installation with changing credentials

> NOTE!
> Currently changing the parameters still involve manual password hashing, as the hash has to be entered in the internal_users.yml of wazuh.
> The current implementation should only be a temporary solution, as the helm engine might get the ability to create bcrypt hashes with setting rounds / costs as part of the already existing bcrypt function.

When changing `indexer.cred.password` you also have to adjust `indexer.cred.passwordHash` in order to get the correct value, you have to hash the password with bcrypt and 12 rounds / costs. You can do so via CLI or some online converter in the web.

Same applies when changing `dashboard.cred.password`

### External internal users (Argo CD / External Secrets)

Argo CD renders Helm templates without looking up live Secrets. To keep user hashes outside
Git, have External Secrets (or another controller) create a Secret in the release namespace
with the **complete** `internal_users.yml` under that exact key, then reference it:

```yaml
indexer:
  cred:
    existingSecret: wazuh-indexer-credentials
  config:
    internalUsersExistingSecret: wazuh-internal-users
dashboard:
  cred:
    existingSecret: wazuh-dashboard-credentials
    username: kibanaserver
```

The chart mounts only that key at
`/usr/share/wazuh-indexer/config/opensearch-security/internal_users.yml` in both the indexer
StatefulSet and the securityadmin Job. It omits the file from its own securityconfig Secret;
there is no fallback to the demo users if the external Secret or key is missing. The Pod
waits for the required Secret/key. `roles.yml`, `roles_mapping.yml` and `config.yml` remain
chart-managed, including their existing values overrides.

`internalUsersExistingSecret` and the inline `indexer.config.internalUsers` override cannot
be used together. Use a different name from the chart-managed `<indexer-fullname>-securityconfig`
Secret. Leaving the new setting empty keeps the previous behavior.

In this mode, generated role mappings use **`dashboard.cred.username` directly**, without
`lookup`. Set it to the dashboard user in the external users file and to the `DASHBOARD_USERNAME`
in the dashboard credential Secret. The username is not a password. The separate credential
Secrets still need the existing `INDEXER_USERNAME`/`INDEXER_PASSWORD` and
`DASHBOARD_USERNAME`/`DASHBOARD_PASSWORD` keys; their plaintext passwords must match the hashes
in `internal_users.yml`. Hash keys in those credential Secrets are not needed in this mode.
This setting does not create or rotate the credential Secrets.

For Argo CD, ensure the external Secret is ready before the indexer Pods and securityadmin
hook need it. Sync ordering can arrange that dependency, but it does not make Helm `lookup`
available. Default hooks are unchanged: Helm runs securityadmin after install/upgrade;
Argo CD maps these to `PostSync`. Custom `indexer.job.annotations` replace the defaults.

Updating the external Secret alone does **not** apply users. After it is ready, run a Helm
upgrade or a full Argo CD sync that recreates the securityadmin hook. The file replaces the
internal user database rather than merging users created through the UI/API. Existing
`subPath` mounts do not refresh automatically; the fresh Job reads the new file and applies
it to the security index. An indexer restart alone is not a substitute for this step.
See [UPGRADING.md](UPGRADING.md#251--252) before migration or credential rotation.

### Archiving every event

Wazuh only indexes alerts by default, so events matching no rule — syslog forwarded from
another collector, for instance — are dropped and never reach the dashboard. To keep them:

```yaml
wazuh:
  archives:
    enabled: true
```

That sets `<logall_json>yes</logall_json>` on master and worker and enables filebeat's
`archives` fileset. Both halves are required, which is why it is one switch. Archives are
unfiltered, so expect a large increase in indexer storage.

> NOTE!
> The switch only reaches the *generated* configs. `wazuh.masterConf`, `wazuh.workerConf`
> and `wazuh.filebeat.config` replace their file outright and therefore win over it. If you
> set one of them, carry the setting yourself — `<logall_json>yes</logall_json>` in the ossec
> config, `archives.enabled: true` in filebeat's `wazuh` module. Miss one half and either the
> managers write archives that never ship, or filebeat tails a file nobody writes; neither
> fails loudly.

### NetworkPolicy DNS egress

Every NetworkPolicy (dashboard, indexer, master, workers) allows DNS over UDP and TCP 53 to
the peers in `global.networkPolicy.dns.to`, by default the `kube-dns`/`coredns` pods in
`kube-system`. Replace the list when your DNS servers live elsewhere. With NodeLocal DNSCache
the pods query a link-local IP on their node, which no pod selector matches, so add it as an
`ipBlock`:

```yaml
global:
  networkPolicy:
    dns:
      to:
        - ipBlock:
            cidr: 169.254.25.10/32
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
```

An empty list (`to: []`) allows 53 to any destination.

> UPGRADE NOTES from 2.1.1: DNS was UDP-only, so answers too large for UDP failed. TCP 53 is
> now allowed to the same peers. The default peers are unchanged.

### Receiving syslog

With `wazuh.syslog_enable: true` (the default) the workers listen for syslog on port 514.
`wazuh.syslog.protocols` picks the transports, `tcp` (default), `udp` or both:

```yaml
wazuh:
  syslog:
    protocols: [udp, tcp]
    allowedIps:
      - 10.0.0.0/8
  loadBalancer:
    enabled: true
    ports: ["registration", "agents-events", "syslog-udp", "syslog-tcp"]
```

Each protocol gets its own `<remote>` in the worker config, with the same `allowedIps` and
dual-stack settings. The worker container ports, the worker Service, the worker
NetworkPolicy and the LoadBalancer are generated from the same list, so they always match
what remoted actually listens on. On the LoadBalancer the syslog ports are named
`syslog-tcp` and `syslog-udp`, and they target the workers' named ports, so syslog never
reaches the master, which has no listener. Only the master sits behind it when the workers
are disabled, so no syslog port is added then.

The listener has neither TLS nor authentication, and `allowedIps` only filters on the source
IP once the packets reach remoted. `wazuh.syslog.networkPolicyFrom` also restricts the
senders at the network level: its NetworkPolicy peers become the `from` of the worker
NetworkPolicy's 514 rule, for every listed protocol. It is empty by default, which keeps 514
open to any source. `wazuh.worker.networkPolicy.extraIngresses` cannot do this, since
NetworkPolicy rules only add up.

```yaml
wazuh:
  syslog:
    networkPolicyFrom:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: log-shippers
      - ipBlock:
          cidr: 10.0.0.0/8
```

> UPGRADE NOTES from 2.1.x: the LoadBalancer no longer exposes syslog by default, the worker
> NetworkPolicy only opens the listed protocols, and the syslog Service ports are renamed.
> Adding or removing a protocol on an existing release needs extra steps. See
> [UPGRADING.md](./UPGRADING.md#21x--220).

### Reloading the ruleset after upgrades

Only the master reads `wazuh.localRules` and `wazuh.localDecoder` from the ConfigMap, when it
starts. The workers receive the master's `etc/rules`, `etc/decoders` and `etc/lists` through
the Wazuh cluster sync, but they start analysisd before that sync, and nothing reloads it
afterwards. After an upgrade that changes the ruleset, the workers therefore keep running the
previous one, even when every pod was restarted.

`wazuh.rulesetReload.enabled` adds a Job, run after `helm install`, `upgrade` and `rollback`
(and as an Argo CD `PostSync` hook), that fixes this:

```yaml
autoreload:
  enabled: true # required: restarts the master when the ConfigMap changes
wazuh:
  rulesetReload:
    enabled: true
```

The Job waits for both manager StatefulSets to finish their rollout, for every expected node
(the master and `wazuh.worker.replicas` workers) to join the cluster, and for their ruleset
files to be synced. It checks that the master serves the ConfigMap's `local_rules.xml` and
`local_decoder.xml`, then calls `PUT /cluster/analysisd/reload` once. A worker only applies a
reload at the end of its next cluster sync and reports the outcome in its own logs, so the Job
then waits until every node has logged a new `Ruleset reloaded successfully` and, through the
Wazuh API, runs the decoders and rules the master has loaded. It fails, naming the nodes, if
that does not happen within `wazuh.rulesetReload.timeoutSeconds`.
It only reads the two manager StatefulSets through the Kubernetes API, and uses the API
credentials of `wazuh.apiCred` (or its `existingSecret`). The chart's API certificate is
self-signed, so the Job does not verify it.

- Helm waits for the Job up to `--timeout` (5m by default). The default
  `timeoutSeconds: 240` covers the rollout, the sync and the reload; if you raise it, keep
  `--timeout` at least 60s above it, so that the Job reports which node it waited for.
- On a first `helm install`, the budget also covers volume provisioning and the first boot of
  every manager. If the Job runs out of time there, the release is marked failed (and removed
  with `--atomic` or `--rollback-on-failure`); raise `timeoutSeconds` and `--timeout` for a
  slow cluster.
- Argo CD runs the Job after a full sync, once the application is healthy. Selective syncs do
  not run hooks.
- The Job does not run when the ConfigMap is edited outside Helm or Argo CD, or when pods are
  restarted by another tool (e.g. Reloader). Run `PUT /cluster/analysisd/reload` then.
- The Job reloads once on every run, even when nothing in the ruleset changed: the loaded
  rules the API returns leave out some options (e.g. `no_full_log`, `json_null_field`), so
  matching nodes do not prove that a node runs the current ruleset. A reload drops the events
  analysisd has queued and resets the state of frequency and timeframe rules.
- No API shows the CDB lists analysisd has loaded: they are reloaded, but not compared.
- Every expected node must be in the cluster. If workers keep leaving it (see the master's
  `logs/cluster.log`), the Job fails the release rather than reload part of the cluster.
- When the Job fails, read its log (`kubectl logs job/<release>-wazuh-ruleset-reload`). A
  worker writes the outcome of its reload only to its own `logs/cluster.log`. A failed Job is
  kept until the next run, and `helm uninstall` does not delete it.
- Each comparison returns a node's whole loaded ruleset (about 4.5 MB of JSON with the default
  rules) through the master's API, which grows the master's API processes by a few hundred MiB.
  The Job reads the master's ruleset once and polls only the nodes not done yet, but a
  master already close to its memory limit (`wazuh.master.resources`) can be OOM-killed.

### Exposing the API through a Gateway

The manager API (port 55000 on every manager) serves, by default, the self-signed certificate the
manager image generates on first start, so clients cannot verify it. `wazuh.api.certificate.enabled`
has cert-manager issue it instead (Secret `api-tls`, mounted over the image's file on every start),
from the chart's CA issuer or any `issuerRef`. `wazuh.api.gateway` then exposes the API through
Gateway API resources, the way `dashboard.gateway` exposes the dashboard, and adds a
`BackendTLSPolicy` so the Gateway verifies the API certificate:

```yaml
wazuh:
  api:
    certificate:
      issuerRef:                 # omit to sign with the chart's CA (certificates.enabled)
        name: letsencrypt-prod
        kind: ClusterIssuer
      serviceNames: false        # a public CA: only the Gateway host on the certificate
    gateway:
      enabled: true
      host: wazuh-api.example.com
      parentRef:
        name: internal
        namespace: gateway-system
      listenerSet:
        enabled: false           # the parent Gateway already has a listener for the host
      backendTLS:
        wellKnownCACertificates: System   # public issuer; otherwise caCertificateRef.name
        options:
          kgateway.dev/min-tls-version: "1.3"   # kgateway 2.5.0+, see below
      networkPolicyFrom:                  # the Gateway's data-plane pods (master NetworkPolicy)
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: gateway-system
          podSelector:
            matchLabels:
              gateway.networking.k8s.io/gateway-name: internal
```

A public CA only issues public names, so `serviceNames: false` keeps the in-cluster Service
names off the certificate (CN and SANs are then the Gateway host and `dnsNames`). With the
chart's own CA, point `backendTLS.caCertificateRef.name` at a ConfigMap holding its `ca.crt`
(trust-manager can keep one from the `wazuh-root-secret` Secret); the key may hold a PEM bundle
of several CAs. The Gateway always validates the Gateway host, a SAN in both modes.
`networkPolicyFrom` opens the API pod port on the master NetworkPolicy for the Gateway pods only;
empty, the port is open to any source once the Gateway is enabled.

The manager API accepts only CBC ciphers on TLS 1.2 (uvicorn's default `ssl_ciphers`), while
Envoy-based Gateways offer TLS 1.2 with AEAD ciphers by default, so the handshake fails with
the backend closing the connection. `backendTLS.options` passes implementation-specific
`spec.options` to the policy; with kgateway 2.5.0 or later, `kgateway.dev/min-tls-version: "1.3"`
makes the Gateway negotiate TLS 1.3, which the API supports with modern ciphers. Earlier kgateway
releases ignore BackendTLSPolicy options, so the handshake keeps failing there.

The certificate is renewed by cert-manager and loaded by the managers on their next restart.
Changing the issuer or the CA the Gateway trusts is a staged change: see
[UPGRADING.md](UPGRADING.md#changing-the-api-certificate-issuer-or-the-gateways-ca).

### Values validation

The chart ships a `values.schema.json`, so Helm rejects unknown keys at `install`,
`upgrade`, `template` and `lint` time instead of silently ignoring them:

```
Error: values don't meet the specifications of the schema(s) in the following chart(s):
wazuh:
- at '/dashboard': additional properties 'replica' not allowed
```

Kubernetes passthrough fields (`resources`, `affinity`, `tolerations`, `securityContext`,
probes, `annotations`, `extraSpec.*`...) and the `cert-manager` sub-chart values stay free-form.

> BREAKING CHANGE when upgrading from a chart version without the schema:
> values that used to be silently ignored now make `helm install`/`upgrade` fail. This includes
> typos, keys the chart never supported, and obsolete keys carried over by
> `helm upgrade --reuse-values`. Each such key was a no-op, so removing it, or moving it to the
> supported key, does not change what was deployed before. Check your values before upgrading with:
>
> ```
> helm template wazuh wazuh/wazuh --version <new version> -f my-values.yaml > /dev/null
> ```

## Parameters

### global These parameters control the global networking behavior across all services.

| Name                              | Description                                        | Value   |
| --------------------------------- | -------------------------------------------------- | ------- |
| `global.dualStack.enabled`        | Enables dual-stack networking logic globally.      | `false` |
| `global.dualStack.ipFamilyPolicy` | Sets the IP family policy for Kubernetes Services. | `""`    |
| `global.dualStack.ipFamilies`     | A list defining the order of IP families.          | `[]`    |

### cert-manager This are the parameters for the official sub-chart for cert-manager, here you

| Name                   | Description                                              | Value   |
| ---------------------- | -------------------------------------------------------- | ------- |
| `cert-manager.enabled` | this enabled or disables the sub-chart getting deployed. | `false` |

### certificates If cert-manager is present, the certificates can be generated automatically.

| Name                                 | Description                                                                  | Value        |
| ------------------------------------ | ---------------------------------------------------------------------------- | ------------ |
| `certificates.enabled`               | deploy all certificates and issuer configuration with certmanager if enabled | `true`       |
| `certificates.requestPolicy.enabled` | Enable CertificateRequestPolicy                                              | `false`      |
| `certificates.issuer.name`           | of the issuer used for signing the certificates. If this is null             | `nil`        |
| `certificates.issuer.type`           | defines the type of the issuer, possible values are issuer and               | `issuer`     |
| `certificates.duration`              | timeframe for validity of cert.                                              | `2160h`      |
| `certificates.renewBefore`           | timeframe before the cert gets renewed.                                      | `360h`       |
| `certificates.subject.organization`  | Organization for the internal certificate.                                   | `Company`    |
| `certificates.subject.country`       | Country for the internal certificate.                                        | `US`         |
| `certificates.subject.locality`      | Locality for the internal certificate.                                       | `California` |

### externalIndexer configuration of the wazuh indexer.

| Name                      | Description                               | Value                               |
| ------------------------- | ----------------------------------------- | ----------------------------------- |
| `externalIndexer.enabled` | defines if we use external indexer or not | `false`                             |
| `externalIndexer.host`    | defines external indexer address          | `https://wazuh-indexer.example.com` |
| `externalIndexer.port`    | defines external indexer port             | `9200`                              |

### indexer configuration of the wazuh indexer.

| Name                                                  | Description                                                                                                                                                        | Value                                                          |
| ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------- |
| `indexer.enabled`                                     | defines if we deploy indexer or not                                                                                                                                | `true`                                                         |
| `indexer.fullnameOverride`                            | String to fully override the fullname of the indexer resources.                                                                                                    | `nil`                                                          |
| `indexer.serviceAccount.create`                       | Create service account for indexer                                                                                                                                 | `false`                                                        |
| `indexer.serviceAccount.annotations`                  | Annotations for indexer service account                                                                                                                            | `{}`                                                           |
| `indexer.serviceAccount.name`                         | Name of the indexer service account                                                                                                                                | `wazuh-indexer`                                                |
| `indexer.serviceAccount.automountServiceAccountToken` | Mount the service account token in the pods                                                                                                                        | `false`                                                        |
| `indexer.replicas`                                    | number of replicas used in statefulset.                                                                                                                            | `3`                                                            |
| `indexer.annotations`                                 | additional annotations set on statefulset.                                                                                                                         | `{}`                                                           |
| `indexer.extraPodLabels`                              | Extra labels to add to the indexer pods.                                                                                                                           | `{}`                                                           |
| `indexer.updateStrategy`                              | updateStrategy for the statefulset.                                                                                                                                | `RollingUpdate`                                                |
| `indexer.images.repository`                           | name of the image used.                                                                                                                                            | `wazuh/wazuh-indexer`                                          |
| `indexer.images.tag`                                  | Tag of the image.                                                                                                                                                  | `4.14.12`                                                      |
| `indexer.images.pullPolicy`                           | pullPolicy of the image.                                                                                                                                           | `IfNotPresent`                                                 |
| `indexer.images.imagePullSecrets.enabled`             | Enable pulling image using secret.                                                                                                                                 | `false`                                                        |
| `indexer.images.imagePullSecrets.secret`              | Map of secret names to authenticate.                                                                                                                               | `{}`                                                           |
| `indexer.resources.requests.cpu`                      | Minimum CPU assigned to the pod.                                                                                                                                   | `500m`                                                         |
| `indexer.resources.requests.memory`                   | Minimum memory assigned to the pod.                                                                                                                                | `1Gi`                                                          |
| `indexer.resources.limits.cpu`                        | Maximum CPU used by the pod.                                                                                                                                       | `1000m`                                                        |
| `indexer.resources.limits.memory`                     | Maximum memory used by the pod.                                                                                                                                    | `2Gi`                                                          |
| `indexer.pdb.enabled`                                 | Enables pdb for indexer.                                                                                                                                           | `true`                                                         |
| `indexer.livenessProbe.periodSeconds`                 | How often to perform the probe.                                                                                                                                    | `20`                                                           |
| `indexer.livenessProbe.timeoutSeconds`                | When the probe times out.                                                                                                                                          | `5`                                                            |
| `indexer.livenessProbe.failureThreshold`              | Minimum failures for the probe to be considered failed after having succeeded.                                                                                     | `10`                                                           |
| `indexer.livenessProbe.successThreshold`              | Minimum successes for the probe to be considered successful after having failed.                                                                                   | `1`                                                            |
| `indexer.livenessProbe.initialDelaySeconds`           | Delay before liveness probe is initiated.                                                                                                                          | `10`                                                           |
| `indexer.readinessProbe.periodSeconds`                | How often to perform the probe.                                                                                                                                    | `20`                                                           |
| `indexer.readinessProbe.timeoutSeconds`               | When the probe times out.                                                                                                                                          | `5`                                                            |
| `indexer.readinessProbe.failureThreshold`             | Minimum failures for the probe to be considered failed after having succeeded.                                                                                     | `10`                                                           |
| `indexer.readinessProbe.successThreshold`             | Minimum successes for the probe to be considered successful after having failed.                                                                                   | `1`                                                            |
| `indexer.readinessProbe.initialDelaySeconds`          | Delay before liveness probe is initiated.                                                                                                                          | `10`                                                           |
| `indexer.securityContext.fsGroup`                     | Set the pods Security Context fsGroup.                                                                                                                             | `1000`                                                         |
| `indexer.networkPolicy.enabled`                       | Specifies whether a NetworkPolicy should be created.                                                                                                               | `true`                                                         |
| `indexer.networkPolicy.extraIngresses`                | specify additional ingress rules for the NetworkPolicy.                                                                                                            | `[]`                                                           |
| `indexer.networkPolicy.extraEgresses`                 | specify additional egress rules for the NetworkPolicy.                                                                                                             | `[]`                                                           |
| `indexer.service.type`                                | Type of the created service.                                                                                                                                       | `ClusterIP`                                                    |
| `indexer.service.annotations`                         | Annotations of the created service.                                                                                                                                | `{}`                                                           |
| `indexer.service.httpPort`                            | Port for the http endpoint.                                                                                                                                        | `9200`                                                         |
| `indexer.service.nodes`                               | Port for the nodes endpoint.                                                                                                                                       | `9300`                                                         |
| `indexer.service.metrics`                             | Port for the metrics endpoint.                                                                                                                                     | `9600`                                                         |
| `indexer.nodeSelector`                                | nodeSelector                                                                                                                                                       | `{}`                                                           |
| `indexer.tolerations`                                 | Tolerations for indexer pods                                                                                                                                       | `[]`                                                           |
| `indexer.affinity`                                    | Affinity rules for indexer pods                                                                                                                                    | `{}`                                                           |
| `indexer.dnsPolicy`                                   | DNS policy for the pod                                                                                                                                             | `""`                                                           |
| `indexer.dnsConfig`                                   | DNS configuration for the pod                                                                                                                                      | `{}`                                                           |
| `indexer.additionalEnv`                               | Possibility to define additional env vars in the pod.                                                                                                              | `[]`                                                           |
| `indexer.additionalVolumes`                           | Possibility to define additional volumes in the pod.                                                                                                               | `[]`                                                           |
| `indexer.additionalVolumeMounts`                      | Possibility to define additional volumeMounts in the pod.                                                                                                          | `[]`                                                           |
| `indexer.config.opensearch`                           | Override for opensearch.yml. If empty, the chart default is used.                                                                                                  | `""`                                                           |
| `indexer.config.internalUsers`                        | Override for internal_users.yml. If empty, the chart default is used.                                                                                              | `""`                                                           |
| `indexer.config.internalUsersExistingSecret`          | Existing Secret containing internal_users.yml, mounted by the indexer and securityadmin Job instead of generating the file. Mutually exclusive with internalUsers. | `""`                                                           |
| `indexer.config.securityConfig`                       | Override for config.yml (OpenSearch security config). If empty, the chart default is used.                                                                         | `""`                                                           |
| `indexer.config.rolesMapping`                         | Override for roles_mapping.yml. If empty, the chart default is used.                                                                                               | `""`                                                           |
| `indexer.config.roles`                                | Override for roles.yml. If empty, the chart default is used.                                                                                                       | `""`                                                           |
| `indexer.config.tenants`                              | Override for tenants.yml. If empty, the chart default is used.                                                                                                     | `""`                                                           |
| `indexer.config.nodesDn`                              | Override for nodes_dn.yml. If empty, the chart default is used.                                                                                                    | `""`                                                           |
| `indexer.config.whitelist`                            | Override for whitelist.yml. If empty, the chart default is used.                                                                                                   | `""`                                                           |
| `indexer.additionalConfigs`                           | Additional configurations to add to the configmap                                                                                                                  | `{}`                                                           |
| `indexer.ldap.enabled`                                | Enable LDAP authentication domain                                                                                                                                  | `false`                                                        |
| `indexer.ldap.order`                                  | Auth domain order (lower = higher priority)                                                                                                                        | `5`                                                            |
| `indexer.ldap.enableSSL`                              | Enable SSL                                                                                                                                                         | `false`                                                        |
| `indexer.ldap.enableStartTLS`                         | Enable Start TLS                                                                                                                                                   | `false`                                                        |
| `indexer.ldap.enableSSLClientAuth`                    | Enable SSL client auth                                                                                                                                             | `false`                                                        |
| `indexer.ldap.verifyHostnames`                        | Verify hostnames                                                                                                                                                   | `true`                                                         |
| `indexer.ldap.hosts`                                  | List of LDAP hosts (host:port)                                                                                                                                     | `["localhost:389"]`                                            |
| `indexer.ldap.bindDn`                                 | Distinguished name for LDAP bind user                                                                                                                              | `nil`                                                          |
| `indexer.ldap.existingSecret`                         | Kubernetes Secret containing the LDAP bind password                                                                                                                | `""`                                                           |
| `indexer.ldap.bindPasswordKey`                        | Key in the secret containing the bind password                                                                                                                     | `password`                                                     |
| `indexer.ldap.userbase`                               | LDAP search base for users                                                                                                                                         | `ou=people,dc=example,dc=com`                                  |
| `indexer.ldap.usersearch`                             | LDAP user search filter ({0} is replaced with the username)                                                                                                        | `(sAMAccountName={0})`                                         |
| `indexer.ldap.usernameAttribute`                      | LDAP attribute used as username (null = use DN)                                                                                                                    | `nil`                                                          |
| `indexer.initContainers`                              | Possibility to define additional init containers in the pod.                                                                                                       | `[]`                                                           |
| `indexer.pvc.extraLabels`                             | Add addtional labels to the PersistentVolumeClaim metadata                                                                                                         | `{}`                                                           |
| `indexer.pvc.extraAnnotations`                        | Add addtional annotations to the PersistentVolumeClaim metadata                                                                                                    | `{}`                                                           |
| `indexer.storageSize`                                 | Defines the size of the pvc used by the statefulset.                                                                                                               | `50Gi`                                                         |
| `indexer.storageClass`                                | Defines the storageClass of the pvc used by the statefulset.                                                                                                       | `nil`                                                          |
| `indexer.cred.existingSecret`                         | Name of the existingSecret which holds the key "INDEXER_PASSWORD".                                                                                                 | `""`                                                           |
| `indexer.cred.password`                               | Value of the password for the admin user.                                                                                                                          | `WazuhSecretPassword`                                          |
| `indexer.cred.passwordHash`                           | Hash of the password for the admin user.                                                                                                                           | `$2a$12$zGWIT7wkPKT/zww3bmMyp.KuWXH4RzgxiB91Q8NGFcqpyPy.R2Rcq` |

### indexer.snapshot Configuration for OpenSearch snapshot repositories.

| Name                                    | Description                                              | Value               |
| --------------------------------------- | -------------------------------------------------------- | ------------------- |
| `indexer.snapshot.enabled`              | Enable snapshot repository configuration on the indexer. | `false`             |
| `indexer.snapshot.fs.path`              | Path inside the container where snapshots are stored.    | `/mnt/snapshots`    |
| `indexer.snapshot.fs.storageSize`       | Size of the PVC used for the snapshot volume.            | `50Gi`              |
| `indexer.snapshot.fs.storageClass`      | StorageClass for the snapshot PVC.                       | `""`                |
| `indexer.snapshot.fs.accessModes`       | Access modes for the snapshot PVC.                       | `["ReadWriteMany"]` |
| `indexer.snapshot.fs.existingClaim`     | Name of an existing PVC to use instead of creating one.  | `""`                |
| `indexer.job.annotations`               | Annotations to add to the indexer job.                   | `{}`                |
| `indexer.job.resources.requests.cpu`    | Minimum CPU assigned to the job pod.                     | `100m`              |
| `indexer.job.resources.requests.memory` | Minimum memory assigned to the job pod.                  | `256Mi`             |
| `indexer.job.resources.limits.cpu`      | Maximum CPU used by the job pod.                         | `500m`              |
| `indexer.job.resources.limits.memory`   | Maximum memory used by the job pod.                      | `1Gi`               |

### dashboard configuration of the wazuh dashboard. Kibana for elasticsearch with Wazuh plugins

| Name                                                    | Description                                                                                                                                                                                         | Value                                                          |
| ------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| `dashboard.enabled`                                     | defines if we deploy dashboard or not                                                                                                                                                               | `true`                                                         |
| `dashboard.serviceAccount.create`                       | Create service account                                                                                                                                                                              | `false`                                                        |
| `dashboard.serviceAccount.annotations`                  | Annotations for service account                                                                                                                                                                     | `{}`                                                           |
| `dashboard.serviceAccount.name`                         | Name of the service account                                                                                                                                                                         | `wazuh-dashboard`                                              |
| `dashboard.serviceAccount.automountServiceAccountToken` | Mount the service account token in the pods                                                                                                                                                         | `false`                                                        |
| `dashboard.replicas`                                    | number of replicas used in deployment.                                                                                                                                                              | `1`                                                            |
| `dashboard.annotations`                                 | additional annotations set on deployment.                                                                                                                                                           | `{}`                                                           |
| `dashboard.extraPodLabels`                              | Extra labels to add to the dashboard pods.                                                                                                                                                          | `{}`                                                           |
| `dashboard.images.repository`                           | name of the image used.                                                                                                                                                                             | `wazuh/wazuh-dashboard`                                        |
| `dashboard.images.tag`                                  | Tag of the image.                                                                                                                                                                                   | `4.14.12`                                                      |
| `dashboard.images.pullPolicy`                           | pullPolicy of the image.                                                                                                                                                                            | `IfNotPresent`                                                 |
| `dashboard.images.updateStrategy`                       | updateStrategy of the image.                                                                                                                                                                        | `OnDelete`                                                     |
| `dashboard.resources.requests.cpu`                      | Minimum CPU assigned to the pod.                                                                                                                                                                    | `500m`                                                         |
| `dashboard.resources.requests.memory`                   | Minimum memory assigned to the pod.                                                                                                                                                                 | `512Mi`                                                        |
| `dashboard.resources.limits.cpu`                        | Maximum CPU used by the pod.                                                                                                                                                                        | `1000m`                                                        |
| `dashboard.resources.limits.memory`                     | Maximum memory used by the pod.                                                                                                                                                                     | `1Gi`                                                          |
| `dashboard.pdb.enabled`                                 | Enables pdb for dashboard.                                                                                                                                                                          | `false`                                                        |
| `dashboard.livenessProbe.periodSeconds`                 | How often to perform the probe.                                                                                                                                                                     | `20`                                                           |
| `dashboard.livenessProbe.timeoutSeconds`                | When the probe times out.                                                                                                                                                                           | `5`                                                            |
| `dashboard.livenessProbe.failureThreshold`              | Minimum failures for the probe to be considered failed.                                                                                                                                             | `10`                                                           |
| `dashboard.livenessProbe.successThreshold`              | Minimum successes.                                                                                                                                                                                  | `1`                                                            |
| `dashboard.livenessProbe.initialDelaySeconds`           | Delay before liveness probe.                                                                                                                                                                        | `10`                                                           |
| `dashboard.readinessProbe.periodSeconds`                | How often to perform the probe.                                                                                                                                                                     | `20`                                                           |
| `dashboard.readinessProbe.timeoutSeconds`               | When the probe times out.                                                                                                                                                                           | `5`                                                            |
| `dashboard.readinessProbe.failureThreshold`             | Minimum failures for the probe to be considered failed.                                                                                                                                             | `10`                                                           |
| `dashboard.readinessProbe.successThreshold`             | Minimum successes.                                                                                                                                                                                  | `1`                                                            |
| `dashboard.readinessProbe.initialDelaySeconds`          | Delay before liveness probe.                                                                                                                                                                        | `10`                                                           |
| `dashboard.securityContext`                             | Parameter to configure the securityContext of the pod.                                                                                                                                              | `{}`                                                           |
| `dashboard.networkPolicy.enabled`                       | Specifies whether a NetworkPolicy should be created.                                                                                                                                                | `true`                                                         |
| `dashboard.networkPolicy.extraIngresses`                | specify additional ingress rules for the NetworkPolicy.                                                                                                                                             | `[]`                                                           |
| `dashboard.networkPolicy.extraEgresses`                 | specify additional egress rules for the NetworkPolicy.                                                                                                                                              | `[]`                                                           |
| `dashboard.service.type`                                | Type of the created service.                                                                                                                                                                        | `ClusterIP`                                                    |
| `dashboard.service.labels`                              | Labels of the created service.                                                                                                                                                                      | `{}`                                                           |
| `dashboard.service.annotations`                         | Annotations of the created service.                                                                                                                                                                 | `{}`                                                           |
| `dashboard.service.httpPort`                            | Port for the http endpoint.                                                                                                                                                                         | `5601`                                                         |
| `dashboard.service.nodePort`                            | Node port of the service, only used when type is NodePort.                                                                                                                                          | `nil`                                                          |
| `dashboard.nodeSelector`                                | nodeSelector                                                                                                                                                                                        | `{}`                                                           |
| `dashboard.tolerations`                                 | Tolerations                                                                                                                                                                                         | `[]`                                                           |
| `dashboard.affinity`                                    | Affinity                                                                                                                                                                                            | `{}`                                                           |
| `dashboard.dnsPolicy`                                   | DNS policy for the pod                                                                                                                                                                              | `""`                                                           |
| `dashboard.dnsConfig`                                   | DNS configuration for the pod                                                                                                                                                                       | `{}`                                                           |
| `dashboard.additionalEnv`                               | Possibility to define additional env vars in the pod.                                                                                                                                               | `[]`                                                           |
| `dashboard.enable_ssl`                                  | with this you will be able to access kibana on http port instead of                                                                                                                                 | `false`                                                        |
| `dashboard.config`                                      | Configuration of the dashboard parameters, this should not be changed.                                                                                                                              | `{{ include "wazuh.dashboard.config" . }}
`                    |
| `dashboard.cred.existingSecret`                         | Name of the existingSecret                                                                                                                                                                          | `""`                                                           |
| `dashboard.cred.password`                               | Value of the password for the kibanaserver user.                                                                                                                                                    | `kibanaserver`                                                 |
| `dashboard.cred.username`                               | Value of the username                                                                                                                                                                               | `kibanaserver`                                                 |
| `dashboard.cred.passwordHash`                           | Hash of the password                                                                                                                                                                                | `$2a$12$7NCZ.l9ntPhou5zNjZIU4uqXNNWMF7SyF6Y6mcjhHTB6Z1eQubHC.` |
| `dashboard.basicAuth.enabled`                           | Enable basicAuth                                                                                                                                                                                    | `true`                                                         |
| `dashboard.basicAuth.order`                             | Order for basicAuth                                                                                                                                                                                 | `4`                                                            |
| `dashboard.basicAuth.challenge`                         | Challenge for basicAuth                                                                                                                                                                             | `true`                                                         |
| `dashboard.server.extraConf`                            | Set extra config for Wazuh Dashboard                                                                                                                                                                | `{}`                                                           |
| `dashboard.ingress.enabled`                             | Enable ingress record generation for dashboard.                                                                                                                                                     | `false`                                                        |
| `dashboard.ingress.className`                           | Defines the ingress class name used.                                                                                                                                                                | `""`                                                           |
| `dashboard.ingress.tls`                                 | Allows to use specific tls certificate.                                                                                                                                                             | `[]`                                                           |
| `dashboard.ingress.annotations`                         | Used for detailed configuration.                                                                                                                                                                    | `{}`                                                           |
| `dashboard.ingress.host`                                | Defines the hostname and URL under which the dashboard gets                                                                                                                                         | `wazuh.example.com`                                            |
| `dashboard.gateway.enabled`                             | Enable Gateway API resources (HTTPRoute + parent) for dashboard, as an alternative to dashboard.ingress.                                                                                            | `false`                                                        |
| `dashboard.gateway.host`                                | Defines the hostname under which the dashboard is exposed through the Gateway.                                                                                                                      | `wazuh.example.com`                                            |
| `dashboard.gateway.annotations`                         | Annotations to add on the ListenerSet.                                                                                                                                                              | `{}`                                                           |
| `dashboard.gateway.parentRef.group`                     | Group of the parent Gateway reference.                                                                                                                                                              | `gateway.networking.k8s.io`                                    |
| `dashboard.gateway.parentRef.kind`                      | Kind of the parent Gateway reference.                                                                                                                                                               | `Gateway`                                                      |
| `dashboard.gateway.parentRef.name`                      | Name of the parent Gateway. Required when dashboard.gateway.enabled is true.                                                                                                                        | `""`                                                           |
| `dashboard.gateway.parentRef.namespace`                 | Namespace of the parent Gateway. Empty when the Gateway is in the same namespace.                                                                                                                   | `""`                                                           |
| `dashboard.gateway.listenerSet.enabled`                 | Create a dedicated ListenerSet and attach the HTTPRoute to it. Disable to attach the HTTPRoute directly to the parent Gateway, for Gateways that do not allow ListenerSets (spec.allowedListeners). | `true`                                                         |
| `dashboard.gateway.tls.enabled`                         | Terminate edge TLS (client to Gateway) on the listener for the dashboard hostname.                                                                                                                  | `false`                                                        |
| `dashboard.gateway.tls.secretName`                      | Name of the Secret holding the edge TLS certificate. Defaults to "<fullname>-dashboard-letsencrypt" when tls.certificate.create is true.                                                            | `""`                                                           |
| `dashboard.gateway.tls.certificate.create`              | Create a cert-manager Certificate for the edge TLS secret, or reuse tls.secretName.                                                                                                                 | `true`                                                         |
| `dashboard.gateway.tls.issuerRef.name`                  | Issuer signing the edge TLS certificate. Required when tls.certificate.create is true.                                                                                                              | `""`                                                           |
| `dashboard.gateway.tls.issuerRef.kind`                  | Kind of the issuer signing the edge TLS certificate (Issuer or ClusterIssuer).                                                                                                                      | `ClusterIssuer`                                                |
| `dashboard.gateway.tls.issuerRef.group`                 | Group of the issuer signing the edge TLS certificate.                                                                                                                                               | `cert-manager.io`                                              |
| `dashboard.gateway.backendTLS.caCertificateRef.name`    | Name of an existing ConfigMap (key ca.crt) used by the Gateway to validate the dashboard backend TLS certificate. Required when dashboard.gateway.enabled and dashboard.enable_ssl are both true.   | `""`                                                           |

### wazuh configuration of the wazuh core component.

| Name                                                   | Description                                                                                                       | Value                                  |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------- | -------------------------------------- |
| `wazuh.enabled`                                        | enable the deployment of wazuh core component                                                                     | `true`                                 |
| `wazuh.serviceAccount.create`                          | Create service account                                                                                            | `false`                                |
| `wazuh.serviceAccount.annotations`                     | Annotations for service account                                                                                   | `{}`                                   |
| `wazuh.serviceAccount.name`                            | Name of the service account                                                                                       | `wazuh-manager`                        |
| `wazuh.serviceAccount.automountServiceAccountToken`    | Mount the service account token in the pods                                                                       | `false`                                |
| `wazuh.syslog_enable`                                  | Enables the syslog of the wazuh instance.                                                                         | `true`                                 |
| `wazuh.syslog.protocols`                               | Syslog listener transports on port 514 (`tcp` and/or `udp`).                                                      | `["tcp"]`                              |
| `wazuh.syslog.allowedIps`                              | IPs or CIDRs allowed to send syslog to the workers.                                                               | `["any"]`                              |
| `wazuh.syslog.networkPolicyFrom`                       | NetworkPolicy peers allowed to reach the workers' syslog port (empty: any source).                                | `[]`                                   |
| `wazuh.archives.enabled`                               | Index every event, not just alerts.                                                                               | `false`                                |
| `wazuh.key`                                            | Defines the key of the wazuh cluster.                                                                             | `c98b62a9b6169ac5f67dae55ae4a9088`     |
| `wazuh.clusterKey.existingSecret`                      | Name of an existing Secret holding the cluster key; when set, wazuh.key is ignored.                               | `""`                                   |
| `wazuh.clusterKey.existingSecretKey`                   | Key of that Secret that holds the cluster key.                                                                    | `key`                                  |
| `wazuh.images.repository`                              | name of the image used.                                                                                           | `wazuh/wazuh-manager`                  |
| `wazuh.images.tag`                                     | Tag of the image.                                                                                                 | `4.14.12`                              |
| `wazuh.images.pullPolicy`                              | pullPolicy of the image.                                                                                          | `IfNotPresent`                         |
| `wazuh.images.imagePullSecrets.enabled`                | Enable pulling image using secret.                                                                                | `false`                                |
| `wazuh.images.imagePullSecrets.secret`                 | Map of secret names to authenticate.                                                                              | `{}`                                   |
| `wazuh.loadBalancer.enabled`                           | Enable LoadBalancer service for external agent connections                                                        | `false`                                |
| `wazuh.loadBalancer.nameOverride`                      | Override the LoadBalancer Service name; empty uses `<fullname>-manager-lb`. Set it to adopt an existing Service in place and keep the same cloud LB/IP. | `""`               |
| `wazuh.loadBalancer.annotations`                       | Annotations for LoadBalancer service                                                                              | `{}`                                   |
| `wazuh.loadBalancer.ports`                             | Inline array of port names to expose; empty means all ports are included                                          | `["registration","agents-events"]`     |
| `wazuh.loadBalancer.loadBalancerSourceRanges`          | List of CIDR ranges allowed to reach the LoadBalancer; rendered whenever non-empty                                | `[]`                                   |
| `wazuh.loadBalancer.externalTrafficPolicy`             | External traffic policy for the LoadBalancer (e.g. Local or Cluster); omitted if empty                            | `""`                                   |
| `wazuh.loadBalancer.internalTrafficPolicy`             | Internal traffic policy for the LoadBalancer (e.g. Cluster or Local); omitted if empty                            | `""`                                   |
| `wazuh.loadBalancer.allocateLoadBalancerNodePorts`     | Whether to allocate node ports for the LoadBalancer; omitted if null                                              | `nil`                                  |
| `wazuh.service.annotations`                            | Annotations of the created service.                                                                               | `{}`                                   |
| `wazuh.service.port`                                   | Port for the http endpoint.                                                                                       | `1516`                                 |
| `wazuh.nodeSelector`                                   | nodeSelector                                                                                                      | `{}`                                   |
| `wazuh.apiCred.existingSecret`                         | name of the existingSecret                                                                                        | `""`                                   |
| `wazuh.apiCred.username`                               | name of the username.                                                                                             | `wazuh-wui`                            |
| `wazuh.apiCred.password`                               | password of the user.                                                                                             | `MyS3cr37P450r.*-`                     |
| `wazuh.api.certificate.enabled`                        | Issue the API server certificate with cert-manager (Secret api-tls). Implied by api.gateway.                      | `false`                                |
| `wazuh.api.certificate.issuerRef.name`                 | Issuer signing the API certificate. Empty: the chart's CA issuer (certificates.issuer).                           | `""`                                   |
| `wazuh.api.certificate.issuerRef.kind`                 | Kind of that issuer (Issuer or ClusterIssuer).                                                                    | `Issuer`                               |
| `wazuh.api.certificate.issuerRef.group`                | Group of that issuer.                                                                                             | `cert-manager.io`                      |
| `wazuh.api.certificate.serviceNames`                   | Put the master Service names on the API certificate (CN + SANs). Off for a public CA.                             | `true`                                 |
| `wazuh.api.certificate.dnsNames`                       | Extra DNS names on the API certificate, next to the Service names and api.gateway.host.                           | `[]`                                   |
| `wazuh.api.gateway.enabled`                            | Expose the API through Gateway API resources (HTTPRoute + parent), as for the dashboard.                          | `false`                                |
| `wazuh.api.gateway.host`                               | Hostname under which the API is exposed through the Gateway.                                                      | `wazuh-api.example.com`                |
| `wazuh.api.gateway.annotations`                        | Annotations to add on the ListenerSet.                                                                            | `{}`                                   |
| `wazuh.api.gateway.parentRef.group`                    | Group of the parent Gateway reference.                                                                            | `gateway.networking.k8s.io`            |
| `wazuh.api.gateway.parentRef.kind`                     | Kind of the parent Gateway reference.                                                                             | `Gateway`                              |
| `wazuh.api.gateway.parentRef.name`                     | Name of the parent Gateway. Required when api.gateway.enabled is true.                                            | `""`                                   |
| `wazuh.api.gateway.parentRef.namespace`                | Namespace of the parent Gateway. Empty when the Gateway is in the same namespace.                                 | `""`                                   |
| `wazuh.api.gateway.listenerSet.enabled`                | Create a ListenerSet for the HTTPRoute. Disable to attach it directly to the parent Gateway.                      | `true`                                 |
| `wazuh.api.gateway.tls.enabled`                        | Terminate edge TLS (client to Gateway) on the listener for the API hostname.                                      | `false`                                |
| `wazuh.api.gateway.tls.secretName`                     | Secret holding the edge TLS certificate. Default "<fullname>-api-letsencrypt" when created.                       | `""`                                   |
| `wazuh.api.gateway.tls.certificate.create`             | Create a cert-manager Certificate for the edge TLS secret, or reuse tls.secretName.                               | `true`                                 |
| `wazuh.api.gateway.tls.issuerRef.name`                 | Issuer signing the edge TLS certificate. Required when tls.certificate.create is true.                            | `""`                                   |
| `wazuh.api.gateway.tls.issuerRef.kind`                 | Kind of the issuer signing the edge TLS certificate (Issuer or ClusterIssuer).                                    | `ClusterIssuer`                        |
| `wazuh.api.gateway.tls.issuerRef.group`                | Group of the issuer signing the edge TLS certificate.                                                             | `cert-manager.io`                      |
| `wazuh.api.gateway.networkPolicyFrom`                  | NetworkPolicy peers allowed to reach the API port on the master (empty: any source).                              | `[]`                                   |
| `wazuh.api.gateway.backendTLS.wellKnownCACertificates` | System: validate the API certificate for api.gateway.host with the system CAs.                                    | `""`                                   |
| `wazuh.api.gateway.backendTLS.options`                 | BackendTLSPolicy spec.options (implementation keys, e.g. kgateway.dev/min-tls-version: "1.3" on kgateway 2.5.0+). | `{}`                                   |
| `wazuh.api.gateway.backendTLS.caCertificateRef.name`   | ConfigMap (key ca.crt, PEM bundle) trusted for the API certificate, unless wellKnownCACertificates.               | `""`                                   |
| `wazuh.authd.enabled`                                  | enable password-based agent registration                                                                          | `true`                                 |
| `wazuh.authd.existingSecret`                           | name of the existingSecret                                                                                        | `""`                                   |
| `wazuh.authd.pass`                                     | password of the authd.                                                                                            | `password`                             |
| `wazuh.authd.force.enabled`                            | Replace an existing agent registered with the same name or IP.                                                    | `true`                                 |
| `wazuh.authd.force.keyMismatch`                        | Replace it when its key does not match the manager's.                                                             | `true`                                 |
| `wazuh.authd.force.disconnectedTime.enabled`           | Replace it when it has been disconnected longer than disconnectedTime.value.                                      | `true`                                 |
| `wazuh.authd.force.disconnectedTime.value`             | How long the existing agent must have been disconnected.                                                          | `1h`                                   |
| `wazuh.authd.force.afterRegistrationTime`              | Replace it when it registered longer ago than this (0 = no wait).                                                 | `1h`                                   |
| `wazuh.initContainer.image`                            | Image used by the update-index container                                                                          | `alpine`                               |
| `wazuh.initContainer.resources.requests.cpu`           | Minimum CPU assigned to the pod.                                                                                  | `250m`                                 |
| `wazuh.initContainer.resources.requests.memory`        | Minimum memory assigned to the pod.                                                                               | `512Mi`                                |
| `wazuh.initContainer.resources.limits.cpu`             | Maximum CPU used by the pod.                                                                                      | `1000m`                                |
| `wazuh.initContainer.resources.limits.memory`          | Maximum memory used by the pod.                                                                                   | `1Gi`                                  |
| `wazuh.extraInitContainers`                            | Parameters for the additional initContainers.                                                                     | `[]`                                   |
| `wazuh.script`                                         | Override for script.sh. If empty, files/script.sh is used.                                                        | `""`                                   |
| `wazuh.masterConf`                                     | Override for master.conf. If empty, the generated ossec config is used.                                           | `""`                                   |
| `wazuh.workerConf`                                     | Override for worker.conf. If empty, the generated ossec config is used.                                           | `""`                                   |
| `wazuh.localDecoder`                                   | Override for local_decoder.xml. If empty, files/local_decoder.xml is used.                                        | `""`                                   |
| `wazuh.localRules`                                     | Override for local_rules.xml. If empty, files/local_rules.xml is used.                                            | `""`                                   |
| `wazuh.rulesetReload.enabled`                          | Post-deployment Job that reloads the ruleset on all nodes (needs autoreload).                                     | `false`                                |
| `wazuh.rulesetReload.timeoutSeconds`                   | Time budget of the Job; keep Helm's --timeout above it.                                                           | `240`                                  |
| `wazuh.rulesetReload.pollIntervalSeconds`              | Seconds between two checks while the Job waits.                                                                   | `10`                                   |
| `wazuh.rulesetReload.resources.requests.cpu`           | Minimum CPU assigned to the Job pod.                                                                              | `50m`                                  |
| `wazuh.rulesetReload.resources.requests.memory`        | Minimum memory assigned to the Job pod.                                                                           | `64Mi`                                 |
| `wazuh.rulesetReload.resources.limits.memory`          | Maximum memory used by the Job pod.                                                                               | `256Mi`                                |
| `wazuh.rulesetReload.podSecurityContext`               | Security context of the Job pod.                                                                                  | `{}`                                   |
| `wazuh.rulesetReload.securityContext`                  | Job container security context, merged over a hardened default.                                                   | `{}`                                   |
| `wazuh.rulesetReload.nodeSelector`                     | nodeSelector of the Job pod.                                                                                      | `{}`                                   |
| `wazuh.rulesetReload.tolerations`                      | Tolerations of the Job pod.                                                                                       | `[]`                                   |
| `wazuh.rulesetReload.affinity`                         | Affinity of the Job pod.                                                                                          | `{}`                                   |
| `wazuh.internalOptions`                                | Override for internal_options.conf. If empty, files/internal_options.conf is used.                                | `""`                                   |
| `wazuh.filebeat.config`                                | Override for filebeat.yml. If empty, the generated config is used.                                                | `""`                                   |
| `wazuh.master.enabled`                                 | Enable the master                                                                                                 | `true`                                 |
| `wazuh.master.annotations`                             | additional annotations set on statefulset.                                                                        | `{}`                                   |
| `wazuh.master.extraPodLabels`                          | Extra labels to add to the master pods.                                                                           | `{}`                                   |
| `wazuh.master.resources.requests.cpu`                  | Minimum CPU assigned to the pod.                                                                                  | `500m`                                 |
| `wazuh.master.resources.requests.memory`               | Minimum memory assigned to the pod.                                                                               | `512Mi`                                |
| `wazuh.master.resources.limits.cpu`                    | Maximum CPU used by the pod.                                                                                      | `1000m`                                |
| `wazuh.master.resources.limits.memory`                 | Maximum memory used by the pod.                                                                                   | `1Gi`                                  |
| `wazuh.master.tolerations`                             | Tolerations for master pods                                                                                       | `[]`                                   |
| `wazuh.master.affinity`                                | Affinity rules for master pods                                                                                    | `{}`                                   |
| `wazuh.master.dnsPolicy`                               | DNS policy for the pod                                                                                            | `""`                                   |
| `wazuh.master.dnsConfig`                               | DNS configuration for the pod                                                                                     | `{}`                                   |
| `wazuh.master.service.type`                            | Type of the created service.                                                                                      | `ClusterIP`                            |
| `wazuh.master.service.annotations`                     | Annotations of the created service.                                                                               | `{}`                                   |
| `wazuh.master.configVolume.defaultMode`                | defaultMode for the manager config volume. If not set, defaults to 0500.                                          | `0755`                                 |
| `wazuh.master.livenessProbe`                           | Parameter to configure the livenessProbe.                                                                         | `{}`                                   |
| `wazuh.master.readinessProbe`                          | Parameter to configure the readinessProbe.                                                                        | `{}`                                   |
| `wazuh.master.additionalEnv`                           | Possibility to define additional env vars in the pod.                                                             | `[]`                                   |
| `wazuh.master.additionalVolumes`                       | Possibility to define additional volumes in the pod.                                                              | `[]`                                   |
| `wazuh.master.additionalVolumeMounts`                  | Possibility to define additional volumeMounts in the pod.                                                         | `[]`                                   |
| `wazuh.master.securityContext.capabilities.add`        | Additional capabilities.                                                                                          | `["SYS_CHROOT"]`                       |
| `wazuh.master.networkPolicy.enabled`                   | Specifies whether a NetworkPolicy should be created.                                                              | `true`                                 |
| `wazuh.master.networkPolicy.extraIngresses`            | specify additional ingress rules                                                                                  | `[]`                                   |
| `wazuh.master.networkPolicy.extraEgresses`             | specify additional egress rules                                                                                   | `[]`                                   |
| `wazuh.master.pvc.extraLabels`                         | Add addtional labels to the PersistentVolumeClaim metadata                                                        | `{}`                                   |
| `wazuh.master.pvc.extraAnnotations`                    | Add addtional annotations to the PersistentVolumeClaim metadata                                                   | `{}`                                   |
| `wazuh.master.storageSize`                             | Defines the size of the pvc used by the statefulset.                                                              | `50Gi`                                 |
| `wazuh.master.storageClass`                            | Defines the storageClass of the pvc used by the statefulset.                                                      | `nil`                                  |
| `wazuh.master.conf`                                    | Config for the wazuh master, do not change!                                                                       | `{{ include "wazuh.master.conf" . }}
` |
| `wazuh.master.extraConf`                               | Gets appended to the wazuh.master.conf.                                                                           | `""`                                   |
| `wazuh.worker.enabled`                                 | Enable the worker                                                                                                 | `true`                                 |
| `wazuh.worker.replicas`                                | number of replicas used in statefulset.                                                                           | `2`                                    |
| `wazuh.worker.annotations`                             | additional annotations set on deployment.                                                                         | `{}`                                   |
| `wazuh.worker.extraPodLabels`                          | Extra labels to add to the worker pods.                                                                           | `{}`                                   |
| `wazuh.worker.resources.requests.cpu`                  | Minimum CPU assigned to the pod.                                                                                  | `500m`                                 |
| `wazuh.worker.resources.requests.memory`               | Minimum memory assigned to the pod.                                                                               | `512Mi`                                |
| `wazuh.worker.resources.limits.cpu`                    | Maximum CPU used by the pod.                                                                                      | `1000m`                                |
| `wazuh.worker.resources.limits.memory`                 | Maximum memory used by the pod.                                                                                   | `1Gi`                                  |
| `wazuh.worker.tolerations`                             | Tolerations for worker pods                                                                                       | `[]`                                   |
| `wazuh.worker.affinity`                                | Affinity rules for worker pods                                                                                    | `{}`                                   |
| `wazuh.worker.dnsPolicy`                               | DNS policy for the pod                                                                                            | `""`                                   |
| `wazuh.worker.dnsConfig`                               | DNS configuration for the pod                                                                                     | `{}`                                   |
| `wazuh.worker.configVolume.defaultMode`                | defaultMode for the worker config volume. If not set, defaults to 0500.                                           | `0755`                                 |
| `wazuh.worker.podAntiAffinity`                         | Pod anti-affinity setting                                                                                         | `soft`                                 |
| `wazuh.worker.podAntiAffinityTopologyKey`              | Topology key for anti-affinity                                                                                    | `kubernetes.io/hostname`               |
| `wazuh.worker.service.type`                            | Type of the created service.                                                                                      | `ClusterIP`                            |
| `wazuh.worker.service.annotations`                     | Annotations of the created service.                                                                               | `{}`                                   |
| `wazuh.worker.pdb.enabled`                             | Enables pdb for worker.                                                                                           | `true`                                 |
| `wazuh.worker.livenessProbe`                           | Parameter to configure the livenessProbe.                                                                         | `{}`                                   |
| `wazuh.worker.readinessProbe`                          | Parameter to configure the readinessProbe.                                                                        | `{}`                                   |
| `wazuh.worker.additionalEnv`                           | Possibility to define additional env vars in the pod.                                                             | `[]`                                   |
| `wazuh.worker.additionalVolumes`                       | Possibility to define additional volumes vars in the pod.                                                         | `[]`                                   |
| `wazuh.worker.additionalVolumeMounts`                  | Possibility to define additional volumeMounts vars in the pod.                                                    | `[]`                                   |
| `wazuh.worker.securityContext.capabilities.add`        | Additional capabilities.                                                                                          | `["SYS_CHROOT"]`                       |
| `wazuh.worker.networkPolicy.enabled`                   | Specifies whether a NetworkPolicy should be created.                                                              | `true`                                 |
| `wazuh.worker.networkPolicy.extraIngresses`            | specify additional ingress rules                                                                                  | `[]`                                   |
| `wazuh.worker.networkPolicy.extraEgresses`             | specify additional egress rules                                                                                   | `[]`                                   |
| `wazuh.worker.pvc.extraLabels`                         | Add addtional labels to the PersistentVolumeClaim metadata                                                        | `{}`                                   |
| `wazuh.worker.pvc.extraAnnotations`                    | Add addtional annotations to the PersistentVolumeClaim metadata                                                   | `{}`                                   |
| `wazuh.worker.storageSize`                             | Defines the size of the pvc used by the statefulset.                                                              | `50Gi`                                 |
| `wazuh.worker.storageClass`                            | Defines the storageClass of the pvc used by the statefulset.                                                      | `nil`                                  |
| `wazuh.worker.conf`                                    | Config for the wazuh worker, do not change!                                                                       | `{{ include "wazuh.worker.conf" . }}
` |
| `wazuh.worker.extraConf`                               | Gets appended to the wazuh.worker.conf.                                                                           | `""`                                   |
| `agent.enabled`                                        | Enable the agent.                                                                                                 | `true`                                 |
| `agent.namePrefix`                                     | Prefix for the agent name.                                                                                        | `""`                                   |
| `agent.serviceAccount.create`                          | defines wazuh agent serviceAccount.                                                                               | `false`                                |
| `agent.serviceAccount.annotations`                     | Annotations for the service account                                                                               | `{}`                                   |
| `agent.serviceAccount.name`                            | Name of the service account                                                                                       | `wazuh-agent`                          |
| `agent.serviceAccount.automountServiceAccountToken`    | Mount the service account token in the pods                                                                       | `false`                                |
| `agent.debug.enabled`                                  | Enable debug mode for the agent.                                                                                  | `false`                                |
| `agent.debug.level`                                    | Run the agent processes in debug mode.                                                                            | `1`                                    |
| `agent.debug.modules`                                  | List of agent processes for which debugging is enabled.                                                           | `["agent","wazuh_modules"]`            |
| `agent.service.port`                                   | Port for the service.                                                                                             | `5000`                                 |
| `agent.service.type`                                   | Type of the created service.                                                                                      | `ClusterIP`                            |
| `agent.service.annotations`                            | Annotations of the created service.                                                                               | `{}`                                   |
| `agent.service.nodePort`                               | Node port of the service, only used when type is NodePort.                                                        | `nil`                                  |
| `agent.labels`                                         | Extra labels for the agent.                                                                                       | `{}`                                   |
| `agent.annotations`                                    | Extra annotations for the agent.                                                                                  | `{}`                                   |
| `agent.podAnnotations`                                 | Extra annotations for the agent.                                                                                  | `{}`                                   |
| `agent.extraPodLabels`                                 | Extra labels to add to the agent pods.                                                                            | `{}`                                   |
| `agent.images.repository`                              | Repository                                                                                                        | `kinseii/wazuh-agent`                  |
| `agent.images.tag`                                     | Tag                                                                                                               | `4.14.1`                               |
| `agent.images.pullPolicy`                              | Pull Policy                                                                                                       | `IfNotPresent`                         |
| `agent.podSecurityContext`                             | Additional capabilities.                                                                                          | `{}`                                   |
| `agent.nodeSelector`                                   | nodeSelector                                                                                                      | `{}`                                   |
| `agent.affinity`                                       | affinity                                                                                                          | `{}`                                   |
| `agent.tolerations`                                    | tolerations                                                                                                       | `[]`                                   |
| `agent.dnsPolicy`                                      | DNS policy for the pod.                                                                                           | `""`                                   |
| `agent.dnsConfig`                                      | DNS configuration for the pod.                                                                                    | `{}`                                   |
