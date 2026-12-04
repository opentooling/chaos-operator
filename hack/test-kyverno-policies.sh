#!/usr/bin/env bash
# Tests the chart's Kyverno policies against a running Kyverno (CI starts one in kind).
# Needs kubectl, helm and yq, and the GremlinExperiment CRD installed. The operator itself is
# not installed: experiments are created with a server-side dry run, which runs Kyverno's
# admission checks and stores nothing.
set -euo pipefail
cd "$(dirname "$0")/.."
CHART=charts/chaos-operator
TMP="$(mktemp -d)"
failures=0

policies() { # extra helm --set arguments
  helm template chaos "$CHART" -n chaos-operator \
    --set gremlin.clusterId=ci --set gremlin.apiKey=x --set kyverno.enabled=true \
    --set 'policy.privilegedNamespaces={chaos-platform}' "$@" \
    | yq 'select(.kind == "ValidatingPolicy")'
}

ns() { # name label=value...
  local name=$1; shift
  kubectl create namespace "$name" --dry-run=client -o yaml | kubectl apply -f - > /dev/null
  [ $# -eq 0 ] || kubectl label namespace "$name" --overwrite "$@" > /dev/null
}

k8s_format() { # namespace name target-namespace
  cat <<JSON
{"apiVersion":"chaos.opentooling.io/v1alpha1","kind":"GremlinExperiment",
 "metadata":{"name":"$2","namespace":"$1"},
 "spec":{"experiment":{"impactDefinition":{"commandType":"CPU"},
   "targetDefinition":{"strategy":{"k8sObjects":[{"namespace":"$3","kind":"DEPLOYMENT","name":"app"}]}}}}}
JSON
}

web_app_format() { # namespace name target-namespace
  cat <<JSON
{"apiVersion":"chaos.opentooling.io/v1alpha1","kind":"GremlinExperiment",
 "metadata":{"name":"$2","namespace":"$1"},
 "spec":{"experiment":{"attackConfiguration":{"command":{"infraCommandType":"cpu"},
   "targets":[{"targetingStrategy":{"type":"Kubernetes","isAll":false,
     "names":[{"kind":"DEPLOYMENT","name":"app","namespace":"$3"}]}}]},"includeNewTargets":true}}}
JSON
}

expect() { # allow|deny "description" "message substring" json
  local want=$1 what=$2 needle=$3 json=$4 out
  if out="$(echo "$json" | kubectl create --dry-run=server -f - 2>&1)"; then got=allow; else got=deny; fi
  if [ "$got" = "$want" ] && { [ "$want" = allow ] || grep -q -- "$needle" <<<"$out"; }; then
    echo "ok   $want: $what"
  else
    echo "FAIL expected $want: $what"; echo "     $out"; failures=$((failures + 1))
  fi
}

# Kyverno compiles a policy and registers its webhook a moment after it is applied.
apply_and_wait() { # file, then a JSON that the new policies deny, and the denial's text
  kubectl apply -f "$1" > /dev/null
  for _ in $(seq 1 60); do
    if ! out="$(echo "$2" | kubectl create --dry-run=server -f - 2>&1)" && grep -q -- "$3" <<<"$out"; then return 0; fi
    sleep 2
  done
  echo "FAIL the policies in $1 never took effect"; kubectl get validatingpolicies -o yaml; exit 1
}

ns team-a chaos.opentooling.io/enabled=true
ns team-a-stage chaos.opentooling.io/enabled=true
ns team-b
ns team-prod chaos.opentooling.io/enabled=true env=prod
ns chaos-platform

echo "== policies with a window that allows no day"
policies --set 'kyverno.allowedWindow.days=null' > "$TMP/closed.yaml"
apply_and_wait "$TMP/closed.yaml" "$(k8s_format team-b probe team-b)" "has not opted in"

expect allow "own opted-in namespace" "" "$(k8s_format team-a own team-a)"
expect allow "another opted-in namespace" "" "$(k8s_format team-a stage team-a-stage)"
expect allow "another opted-in namespace, web-app format" "" "$(web_app_format team-a stage-web team-a-stage)"
expect deny "experiment in a namespace that has not opted in" "team-b has not opted in" "$(k8s_format team-b own team-b)"
expect deny "target in a namespace that has not opted in" "a target namespace has not opted in" "$(k8s_format team-a cross team-b)"
expect deny "target in a namespace that has not opted in, web-app format" "a target namespace has not opted in" \
  "$(web_app_format team-a cross-web team-b)"
expect allow "privileged namespace, not opted in" "" "$(k8s_format chaos-platform gameday team-b)"
expect deny "env=prod namespace outside the allowed window" "may only be created on days" "$(k8s_format team-prod prod team-prod)"

echo "== policies with a window that allows every hour of every day"
policies --set 'kyverno.allowedWindow.days={0,1,2,3,4,5,6}' --set kyverno.allowedWindow.startHour=0 \
  --set kyverno.allowedWindow.endHour=24 > "$TMP/open.yaml"
kubectl apply -f "$TMP/open.yaml" > /dev/null
for _ in $(seq 1 60); do echo "$(k8s_format team-prod probe team-prod)" | kubectl create --dry-run=server -f - > /dev/null 2>&1 && break; sleep 2; done
expect allow "env=prod namespace inside the allowed window" "" "$(k8s_format team-prod prod team-prod)"
expect deny "opt-in still applies" "team-b has not opted in" "$(k8s_format team-b own team-b)"

echo "== Audit mode records instead of refusing"
policies --set 'kyverno.validationActions={Audit}' > "$TMP/audit.yaml"
kubectl apply -f "$TMP/audit.yaml" > /dev/null
for _ in $(seq 1 60); do echo "$(k8s_format team-b probe team-b)" | kubectl create --dry-run=server -f - > /dev/null 2>&1 && break; sleep 2; done
expect allow "not opted in, but Audit" "" "$(k8s_format team-b own team-b)"

[ "$failures" -eq 0 ] && echo "all Kyverno policy checks passed" || { echo "$failures check(s) failed"; exit 1; }
