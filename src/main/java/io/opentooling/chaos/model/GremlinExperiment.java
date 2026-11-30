package io.opentooling.chaos.model;

import io.fabric8.kubernetes.api.model.Namespaced;
import io.fabric8.kubernetes.client.CustomResource;
import io.fabric8.kubernetes.model.annotation.Group;
import io.fabric8.kubernetes.model.annotation.Kind;
import io.fabric8.kubernetes.model.annotation.Plural;
import io.fabric8.kubernetes.model.annotation.Version;

/**
 * GremlinExperiment runs one Gremlin attack, limited to the namespaces the team that created it
 * may use. The CRD is in charts/chaos-operator/crds.
 */
@Group("chaos.opentooling.io")
@Version("v1alpha1")
@Kind("GremlinExperiment")
@Plural("gremlinexperiments")
public class GremlinExperiment extends CustomResource<ExperimentSpec, ExperimentStatus> implements Namespaced {}
