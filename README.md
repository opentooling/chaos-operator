# chaos-operator

Lets the teams on a multi-tenant Kubernetes or OpenShift cluster run [Gremlin](https://www.gremlin.com)
chaos experiments themselves. A team creates a `GremlinExperiment` object holding the Gremlin
experiment as JSON. The operator checks that it only touches namespaces that team may use,
runs it through the Gremlin API, keeps its status up to date, and halts it on request, when its
time is up, or when the object is deleted.

Experiments created in a **privileged namespace** (the platform team's) are not restricted: any
Gremlin API, any namespace, hosts and containers included.

It is a Spring Boot 4 application on Java 21, using the fabric8 Kubernetes client.

```
team-a creates            admission webhook                operator                   Gremlin API
GremlinExperiment ──────► who is asking? (userInfo)  ────► re-check policy  ────────► /kubernetes/attacks/new
in team-a-dev             policy: namespaces, fields,      targets exist? pin UIDs     poll stage
                          limits; RBAC check for every     fill cluster ID             halt: spec.halt,
                          other namespace targeted         send, record attack ID      maxDuration, delete
```

## How the tenancy boundary works

A team may target exactly the namespaces in which it may **create GremlinExperiments**. That is
ordinary Kubernetes RBAC, so it follows whatever already decides who owns a namespace. By
default the chart adds the permission to the built-in `admin` and `edit` roles, so anyone who
can edit a namespace can run experiments in it.

For an experiment created in a tenant (non-privileged) namespace:

1. **Only the Kubernetes API.** The experiment must use Gremlin's Kubernetes attack format
   (`impactDefinition` and `targetDefinition.strategy.k8sObjects`). Every target is a named object
   in a named namespace, so the operator can prove what it touches. Gremlin's host, container
   and service APIs (`api: Attacks`, `api: LegacyAttacks`) are refused, because they can select
   anything the Gremlin agent can reach.
2. **Unknown fields are refused.** In the target section, only `k8sObjects`, `containerSelection`,
   `count` and `percentage` are accepted, and only `namespace`, `kind`, `name`, `uid` and
   `clusterId` on each object. A Gremlin field the operator does not know about could select
   targets in some new way, so the operator refuses it rather than passing it through.
   Names must be plain object names, not patterns.
3. **Namespaces.** A target in the experiment's own namespace is always allowed. For any other
   namespace, the admission webhook runs a `SubjectAccessReview` for the person creating the
   experiment: may they `create gremlinexperiments` in that namespace? The user, groups and extra
   fields come from the API server, so OpenShift scoped tokens are respected. Protected
   namespaces (`openshift-*`, `kube-*`, `default`, the operator's own and the Gremlin agent's, by
   default) are never allowed, whatever access the person has.
4. **This cluster only.** `clusterId` must be this cluster's Gremlin ID, or left out, in which
   case the operator fills it in.
5. **The targets must exist.** Before sending the experiment, the operator looks up each target
   in the namespace it names and pins it by UID. A target that is missing, or whose `uid`
   doesn't match, gets the experiment rejected.
6. **Limits.** Every tenant attack gets a `maxDuration` (default 30m, configurable). The operator
   halts the attack when it is reached, whatever length the impact asks for. Optional limits:
   a cap on `percentage`, and a list of allowed impact types.

Rules 1–4 are applied twice: by the webhook, which can see who is asking and gives the team an
immediate error, and by the operator just before it sends the experiment. The second check
covers access revoked in between and an API server that bypassed the webhook. With no requester
recorded, the operator only allows the experiment's own namespace.

What keeps the record honest:

- The webhook writes the requester (`chaos.opentooling.io/requested-by`, `…/requester-groups`)
  on creation, overwriting anything the team supplied, and puts it back if an update changes it.
- `spec.experiment`, `spec.api` and `spec.maxDuration` cannot change after creation; only
  `spec.halt` can. To change an experiment, create a new one.
- Tenants get no access to `gremlinexperiments/status`, so they cannot fake a phase or an
  attack ID.
- Only the operator may remove the finalizer, so deleting an experiment always halts its
  attack first.
- The Gremlin API key lives in a Secret in the operator's namespace. Tenants never see it.

### Privileged namespaces

Namespaces listed in `policy.privilegedNamespaces` skip all of the above: any API, any
namespace, any cluster ID, no limits apart from the default `maxDuration` (which they may
exceed). They are for the platform team's game days. **Only the platform team should be able to
create objects in them**, because anyone who can create a GremlinExperiment there can attack the
whole cluster.

## Submitting an experiment

Put the Gremlin experiment JSON under `spec.experiment`, either inline in YAML (JSON is valid
YAML) or with the whole object as JSON. Two formats are accepted, and the operator tells them
apart by their fields; `spec.api` can be left out:

- **What the Gremlin web app generates** (`attackConfiguration`): build the experiment in the web
  app against your Deployment, StatefulSet and so on, copy the JSON it shows, and paste it in as it
  is. This is Gremlin's attacks API (`POST /v1/attacks`). See
  [examples/cpu-from-gremlin-web-app.json](examples/cpu-from-gremlin-web-app.json).
- **The Kubernetes attack API's format** (`impactDefinition` and `targetDefinition`, `POST
  /v1/kubernetes/attacks/new`), as below.

In tenant namespaces every target must be a named Kubernetes object, so from the web app pick
Kubernetes targets by name: "all" (`isAll: true`), host, container and service targets are
refused, as is any field the operator doesn't recognise. The status message names each field it
refused and why.

```yaml
apiVersion: chaos.opentooling.io/v1alpha1
kind: GremlinExperiment
metadata:
  name: checkout-cpu
  namespace: team-a-dev
spec:
  maxDuration: 5m
  experiment: {
    "impactDefinition": {
      "commandType": "CPU",
      "commandArgs": {"cliArgs": ["cpu", "-l", "120", "-c", "1", "-p", "80"], "length": 120}
    },
    "targetDefinition": {
      "strategy": {
        "k8sObjects": [{"namespace": "team-a-dev", "kind": "DEPLOYMENT", "name": "checkout"}],
        "percentage": 50
      }
    }
  }
```

```console
$ kubectl apply -f examples/latency-across-team-namespaces.json
$ kubectl get gx -n team-a-dev -o wide
NAME             PHASE     ATTACK                                 STAGE     HALT AT                MESSAGE   AGE
orders-latency   Running   6f0c8a52-…                             Running   2026-11-30T10:42:00Z             1m
$ kubectl patch gx orders-latency -n team-a-dev --type merge -p '{"spec":{"halt":true}}'   # stop it
$ kubectl delete gx orders-latency -n team-a-dev                                             # stop it and remove it
```

The operator passes the impact (`impactDefinition`, or `attackConfiguration.command`) to Gremlin
unchanged; it only reads its type when `policy.allowedImpacts` is set. It fills in this cluster's
ID where a target has none, and checks each target exists. Targetable kinds: `DEPLOYMENT`, `REPLICASET`, `POD`,
`DAEMONSET`, `STATEFULSET`, `SERVICE`, `INGRESS`, `DEPLOYMENTCONFIG`, `REPLICATIONCONTROLLER`,
`ROLLOUT`, `HORIZONTALPODAUTOSCALER`, `PODDISRUPTIONBUDGET`.

Phases: `Pending` → `Launching` → `Running` → `Succeeded` | `Failed` | `Halted`, or `Rejected` if
the policy refused it (the reason is in `status.message` and in an event). An experiment runs
once; to run it again, create it again.

## Install

Prerequisites: the Gremlin agent installed in the cluster with a cluster ID, and a Gremlin API
key with the `EXPERIMENTS_RUN` and `EXPERIMENTS_READ` privileges.

```console
$ oc create namespace chaos-operator
$ oc -n chaos-operator create secret generic gremlin-api-key --from-literal=GREMLIN_API_KEY=…
$ helm install chaos-operator oci://ghcr.io/opentooling/charts/chaos-operator -n chaos-operator \
    --set gremlin.clusterId=prod-eu \
    --set gremlin.teamId=<team uuid> \
    --set gremlin.existingSecret=gremlin-api-key \
    --set 'policy.privilegedNamespaces={chaos-platform}'
```

On OpenShift the service CA issues the webhook's certificate. Elsewhere set
`webhook.certProvider=cert-manager` and an issuer. See [values.yaml](charts/chaos-operator/values.yaml)
for the policy settings. Delete all experiments before uninstalling, so their finalizers are
removed while the operator is still running.

### Optional Kyverno policies

If the cluster runs Kyverno (1.20 or later, for `policies.kyverno.io/v1` ValidatingPolicy), the
chart can add organisational rules on top of the operator's tenancy checks. They are off by
default; `--set kyverno.enabled=true` turns on both:

- **Opt-in namespaces.** Experiments may only be created in namespaces labelled
  `chaos.opentooling.io/enabled=true`, and may only target namespaces with that label, in either
  experiment format. Label with `kubectl label namespace team-a chaos.opentooling.io/enabled=true`.
- **Allowed time window.** In namespaces matching `kyverno.allowedWindow.namespaceSelector`
  (default `env=prod`), experiments may only be created Monday to Friday, 10:00 to 16:00
  Europe/London. Days, hours and time zone are values.

Each can be turned off on its own (`kyverno.optIn.enabled`, `kyverno.allowedWindow.enabled`).
They apply only when an experiment is created, so halting and deleting one is never blocked, and
they leave privileged namespaces alone. They can only refuse more: which namespaces a team may
target is still the operator's decision. To see what they would refuse before enforcing them,
set `kyverno.validationActions={Audit}` and read Kyverno's policy reports.

## The Gremlin API key

To see exactly what the operator sends to Gremlin and what Gremlin answers, set
`gremlin.logTraffic=true`: every request and its full answer is then logged (the API key never is).

The operator sends `Authorization: Key <key>`, as Gremlin documents for API keys. The Secret must
hold the plain key: in `stringData`, or base64-encoded **once** in `data`. The operator removes
whitespace, newlines, quotes and a pasted `Key ` prefix, logs a warning when the key looks
base64-encoded twice, and checks the key against Gremlin at startup:

```console
$ oc logs deploy/chaos-operator -n chaos-operator | grep -i "api key"
INFO  Gremlin accepted the API key (64 characters, f028…5f98)
```

If Gremlin rejects it ("invalid api key"), experiments wait in `Pending` with a message giving the
key's length and first and last four characters (never the key), and continue once the Secret is
fixed and the operator restarted.



The operator's only outbound traffic is to the Gremlin API. It goes through an HTTP proxy if
there is one: `proxy.httpsProxy`, or else the pod's `HTTPS_PROXY` (an OpenShift cluster-wide
proxy sets it), except for hosts in `proxy.noProxy` / `NO_PROXY`. The Kubernetes API is always
reached directly, whatever proxy variables the pod has.

If the proxy inspects TLS (Squid's SSL bump), it re-signs api.gremlin.com with its own CA, and the
operator must trust that CA. Give it in `trustedCA`; it is added to the JVM's CAs, not instead of
them, and a changed bundle is picked up without a restart:

```yaml
proxy:
  httpsProxy: http://squid.example.internal:3128
  noProxy: .svc,.cluster.local
  existingSecret: squid-login        # keys username, password; only if the proxy needs a login
trustedCA:
  openshiftInjected: true            # OpenShift: the cluster's trusted CA bundle, kept current
  # configMap: corporate-ca          # or your own ConfigMap with the CA in PEM
  # key: ca-bundle.crt
```

Without the CA, Gremlin calls fail with a TLS handshake error that names `trustedCA`, and the
experiments wait in `Pending` and retry rather than failing. A proxy refusing the login (407) is
retried the same way. The Gremlin agents and Chao make their own connections to Gremlin; set
their proxy and CA in the Gremlin chart.



- **This governs what is submitted from the cluster**, not the Gremlin web app. People with
  their own Gremlin accounts can still attack anything their Gremlin role allows. Keep those
  roles for the platform team.
- **Gremlin resolves a Kubernetes object's containers within its namespace.** All targetable kinds
  are namespaced, and the operator pins each object by UID.
- **Attack stage parsing is best effort.** The operator reads `stage` and `stageLifecycle` from
  Gremlin's attack record. A stage it doesn't recognise counts as still running, so
  `maxDuration` still applies.
- **One cluster per operator.** Install one per cluster, each with its own cluster ID.

## Development

```console
$ ./gradlew build        # compile, unit tests, integration tests on fabric8's mock API server
$ ./gradlew k3sTest      # end-to-end on a real k3s API server (needs Docker)
$ helm lint charts/chaos-operator -f charts/chaos-operator/ci/openshift-values.yaml
```

To run it against a cluster from your machine (your kubeconfig, no webhook TLS):

```console
$ GREMLIN_API_KEY=… ./gradlew bootRun --args="--chaos.cluster-id=dev \
    --chaos.operator-user=$(oc whoami) --chaos.leader-election=false --server.ssl.enabled=false --server.port=8443"
```

The code is split so the parts that make decisions can be read and tested without a cluster:

| Package | What it is |
|---|---|
| `policy` | The tenancy boundary: what a namespace may run, against what. Plain Java and Jackson. |
| `admission` | The webhook's decisions, on AdmissionReview JSON. |
| `reconcile` | The experiment lifecycle (launch, watch, halt, finalize) against an `ExperimentStore` interface. |
| `gremlin` | The Gremlin API client (JDK HTTP client). |
| `kube` | fabric8: the informer and work queue, leader election, SubjectAccessReviews, status writes. |
| `app` | Spring Boot: configuration (`chaos.*` properties) and the webhook endpoint. |

The CRD is maintained by hand in `charts/chaos-operator/crds`.

### CI

CI runs only the jobs a change needs. A first job compares the push with the commit before it,
or a pull request with its base:

| Job | Runs when these change |
|---|---|
| Secrets and Dockerfile scan | anything |
| Build, unit and integration tests | `src/main`, `src/test`, `src/integrationTest`, `examples`, the CRD, the Gradle build |
| End-to-end tests on k3s | `src/main`, `src/k3sTest`, the CRD, the Gradle build |
| Helm chart | `charts`, `.trivyignore` |
| Kyverno policies on a real Kyverno (kind) | the policy template, `values.yaml`, the CRD, `hack/test-kyverno-policies.sh` |
| Build, smoke-test and scan image | `src/main`, `Dockerfile`, `.dockerignore`, `.trivyignore`, the Gradle build |
| Publish Helm chart | on `main`, when a new image was published or the chart changed |

On `main` a push is compared with the last commit whose CI run succeeded, so the changes of a
failed run are built and published by the next one. A change to `.github/workflows/ci.yml`, the
weekly scheduled run and a manual run (Run workflow) run everything; a manual run on `main` also
publishes the image and chart. A chart-only change publishes the chart with the image of the last commit that
changed the image.
