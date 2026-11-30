package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// API selects the Gremlin endpoint the experiment JSON is sent to.
// +kubebuilder:validation:Enum=Kubernetes;Attacks;LegacyAttacks
type API string

const (
	// APIKubernetes posts to /kubernetes/attacks/new. The body names Kubernetes objects
	// (namespace, kind, name), so the operator can prove which namespaces it touches.
	// It is the only API a tenant namespace may use.
	APIKubernetes API = "Kubernetes"
	// APIAttacks posts to /attacks (service, host and container targeting). Privileged only.
	APIAttacks API = "Attacks"
	// APILegacyAttacks posts to /attacks/new (host and container targeting). Privileged only.
	APILegacyAttacks API = "LegacyAttacks"
)

// Phase is where an experiment is in its life.
type Phase string

const (
	PhasePending   Phase = "Pending"   // accepted, not sent to Gremlin yet
	PhaseLaunching Phase = "Launching" // being sent to Gremlin
	PhaseRunning   Phase = "Running"   // Gremlin accepted it; impact may be active
	PhaseSucceeded Phase = "Succeeded" // Gremlin reports it finished successfully
	PhaseFailed    Phase = "Failed"    // Gremlin reports a failure, or it could not be sent
	PhaseHalted    Phase = "Halted"    // halted: spec.halt, maxDuration reached, or deleted
	PhaseRejected  Phase = "Rejected"  // the tenancy policy refused it; never sent
)

// Terminal reports whether nothing more will happen to an experiment in this phase.
func (p Phase) Terminal() bool {
	switch p {
	case PhaseSucceeded, PhaseFailed, PhaseHalted, PhaseRejected:
		return true
	}
	return false
}

// Annotations the admission webhook stamps on every experiment. Tenants cannot set or change
// them: the webhook overwrites them on create and restores them on update.
const (
	AnnotationRequestedBy     = "chaos.opentooling.io/requested-by"
	AnnotationRequesterGroups = "chaos.opentooling.io/requester-groups"
	// Finalizer makes sure an attack is halted in Gremlin before its experiment goes away.
	Finalizer = "chaos.opentooling.io/halt-attack"
)

// GremlinExperimentSpec is what the team asks for.
type GremlinExperimentSpec struct {
	// API is the Gremlin endpoint the experiment is sent to. Tenant namespaces may only use
	// Kubernetes; Attacks and LegacyAttacks are for privileged namespaces.
	// +kubebuilder:default=Kubernetes
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.api cannot be changed"
	// +optional
	API API `json:"api,omitempty"`

	// Experiment is the Gremlin request body, as JSON, passed to the API unchanged apart from
	// the cluster ID and object UIDs the operator fills in. For the Kubernetes API it has
	// impactDefinition and targetDefinition.strategy.k8sObjects. Immutable.
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	Experiment runtime.RawExtension `json:"experiment"`

	// MaxDuration halts the attack after this long, whatever the impact's own length. It
	// defaults to, and in tenant namespaces may not exceed, the operator's limit.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern=`^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec.maxDuration cannot be changed"
	// +optional
	MaxDuration *metav1.Duration `json:"maxDuration,omitempty"`

	// Halt stops the attack (or stops it starting). Setting it is the one change allowed
	// after creation.
	// +optional
	Halt bool `json:"halt,omitempty"`
}

// TargetRef is a Kubernetes object the experiment targets, as resolved by the operator.
type TargetRef struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	UID       string `json:"uid,omitempty"`
}

// GremlinExperimentStatus is what the operator observed.
type GremlinExperimentStatus struct {
	// +optional
	Phase Phase `json:"phase,omitempty"`
	// AttackID is the Gremlin attack GUID.
	// +optional
	AttackID string `json:"attackID,omitempty"`
	// Stage is the attack stage as Gremlin reports it.
	// +optional
	Stage string `json:"stage,omitempty"`
	// Privileged is true when the experiment was admitted under the privileged-namespace rules.
	// +optional
	Privileged bool `json:"privileged,omitempty"`
	// Targets are the objects the attack was sent against.
	// +optional
	Targets []TargetRef `json:"targets,omitempty"`
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`
	// HaltAt is when the operator halts the attack if it is still running (maxDuration).
	// +optional
	HaltAt *metav1.Time `json:"haltAt,omitempty"`
	// +optional
	FinishedAt *metav1.Time `json:"finishedAt,omitempty"`
	// +optional
	Message string `json:"message,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// GremlinExperiment runs one Gremlin attack, limited to the namespaces the team may use.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=gx;gremlin,categories=chaos
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Attack",type=string,JSONPath=`.status.attackID`,priority=1
// +kubebuilder:printcolumn:name="Stage",type=string,JSONPath=`.status.stage`
// +kubebuilder:printcolumn:name="Halt At",type=date,JSONPath=`.status.haltAt`,priority=1
// +kubebuilder:printcolumn:name="Message",type=string,JSONPath=`.status.message`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type GremlinExperiment struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   GremlinExperimentSpec   `json:"spec"`
	Status GremlinExperimentStatus `json:"status,omitempty"`
}

// GremlinExperimentList is a list of GremlinExperiments.
// +kubebuilder:object:root=true
type GremlinExperimentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GremlinExperiment `json:"items"`
}

// EffectiveAPI returns the API, defaulting to Kubernetes.
func (s *GremlinExperimentSpec) EffectiveAPI() API {
	if s.API == "" {
		return APIKubernetes
	}
	return s.API
}
