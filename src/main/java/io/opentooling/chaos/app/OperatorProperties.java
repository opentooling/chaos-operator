package io.opentooling.chaos.app;

import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Operator settings, bound from {@code chaos.*} (command-line arguments, environment variables or
 * application.yaml). The chart sets them as arguments.
 *
 * @param clusterId this cluster's ID in Gremlin (required)
 * @param teamId the Gremlin team ID
 * @param apiUrl the Gremlin API base URL
 * @param apiKey the Gremlin API key; the chart passes it as GREMLIN_API_KEY from a Secret
 * @param privilegedNamespaces namespaces whose experiments are unrestricted
 * @param protectedNamespaces namespace globs tenant experiments may never target
 * @param maxDuration longest a tenant attack may run before it is halted (0 for no limit)
 * @param maxPercentage most a tenant may set targetDefinition.strategy.percentage to (0: no cap)
 * @param allowedImpacts impact types tenants may run (empty: all)
 * @param pollInterval how often running attacks are checked in Gremlin
 * @param operatorUser the operator's own username, system:serviceaccount:namespace:name
 * @param leaderElection use a lease so only one replica runs attacks
 * @param leaseNamespace namespace of the lease (the operator's own)
 * @param identity this replica's name in the lease (the pod name)
 * @param httpsProxy HTTP proxy for Gremlin API calls, e.g. http://squid.example:3128; defaults to
 *     HTTPS_PROXY
 * @param noProxy hosts reached without the proxy, NO_PROXY form; defaults to NO_PROXY
 * @param proxyUsername proxy user (CHAOS_PROXY_USERNAME), if the proxy needs one
 * @param proxyPassword proxy password (CHAOS_PROXY_PASSWORD)
 * @param trustedCaFiles PEM files of CAs to trust for Gremlin API calls in addition to the JVM's,
 *     e.g. the CA of a TLS-inspecting proxy
 * @param kubernetesApiViaProxy send Kubernetes API calls through HTTPS_PROXY as well; off, so the
 *     in-cluster API server is always reached directly whatever proxy variables the pod has
 */
@ConfigurationProperties("chaos")
public record OperatorProperties(
    String clusterId,
    String teamId,
    @DefaultValue("https://api.gremlin.com/v1") String apiUrl,
    String apiKey,
    @DefaultValue List<String> privilegedNamespaces,
    @DefaultValue({"openshift-*", "kube-*", "default"}) List<String> protectedNamespaces,
    @DefaultValue("30m") Duration maxDuration,
    @DefaultValue("0") int maxPercentage,
    @DefaultValue List<String> allowedImpacts,
    @DefaultValue("15s") Duration pollInterval,
    String operatorUser,
    @DefaultValue("true") boolean leaderElection,
    @DefaultValue("default") String leaseNamespace,
    @DefaultValue("chaos-operator") String identity,
    String httpsProxy,
    String noProxy,
    String proxyUsername,
    String proxyPassword,
    @DefaultValue List<String> trustedCaFiles,
    @DefaultValue("false") boolean kubernetesApiViaProxy) {}
