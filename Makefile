CONTROLLER_GEN ?= go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.19.0
IMG ?= ghcr.io/opentooling/chaos-operator:dev
CHART := charts/chaos-operator

.PHONY: all test lint generate manifests build image chart

all: lint test build

test:
	go test -race -cover ./...

lint:
	test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)
	go vet ./...

# Deep-copy functions, from the API types.
generate:
	$(CONTROLLER_GEN) object paths=./api/...

# The CRD, from the API types' markers, into the chart.
manifests:
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:artifacts:config=$(CHART)/crds

build:
	CGO_ENABLED=0 go build -o bin/chaos-operator ./cmd

image:
	docker build -t $(IMG) .

chart:
	helm lint $(CHART) -f $(CHART)/ci/openshift-values.yaml
	helm template gremlin $(CHART) -n chaos-operator -f $(CHART)/ci/openshift-values.yaml
