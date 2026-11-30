// Package v1alpha1 contains the GremlinExperiment API.
// +kubebuilder:object:generate=true
// +groupName=chaos.opentooling.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion is the API group and version of the GremlinExperiment resource.
	GroupVersion = schema.GroupVersion{Group: "chaos.opentooling.io", Version: "v1alpha1"}

	// SchemeBuilder registers the types of this package with a runtime.Scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types of this package to a runtime.Scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &GremlinExperiment{}, &GremlinExperimentList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
