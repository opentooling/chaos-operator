package policy

// GVK names a Kubernetes kind without importing apimachinery, so this package stays
// dependency-free and easy to test.
type GVK struct {
	Group   string
	Version string
	Kind    string
}

// Kinds maps every Kubernetes object kind Gremlin can target (its K8sTarget.kind enum) to the
// Kubernetes kind the operator looks up to prove the object exists in the namespace named.
// Every one of them is namespaced, and Gremlin resolves the containers it attacks from the
// object within that namespace.
var Kinds = map[string]GVK{
	"DEPLOYMENT":              {"apps", "v1", "Deployment"},
	"REPLICASET":              {"apps", "v1", "ReplicaSet"},
	"POD":                     {"", "v1", "Pod"},
	"DAEMONSET":               {"apps", "v1", "DaemonSet"},
	"STATEFULSET":             {"apps", "v1", "StatefulSet"},
	"SERVICE":                 {"", "v1", "Service"},
	"INGRESS":                 {"networking.k8s.io", "v1", "Ingress"},
	"DEPLOYMENTCONFIG":        {"apps.openshift.io", "v1", "DeploymentConfig"},
	"REPLICATIONCONTROLLER":   {"", "v1", "ReplicationController"},
	"ROLLOUT":                 {"argoproj.io", "v1alpha1", "Rollout"},
	"HORIZONTALPODAUTOSCALER": {"autoscaling", "v2", "HorizontalPodAutoscaler"},
	"PODDISRUPTIONBUDGET":     {"policy", "v1", "PodDisruptionBudget"},
}
