// Command chaos-operator runs Gremlin experiments declared as GremlinExperiment objects,
// limited to the namespaces the team that created them may use.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	"github.com/opentooling/chaos-operator/api/v1alpha1"
	"github.com/opentooling/chaos-operator/internal/controller"
	"github.com/opentooling/chaos-operator/internal/gremlin"
	"github.com/opentooling/chaos-operator/internal/policy"
	gxwebhook "github.com/opentooling/chaos-operator/internal/webhook"
)

// version is set at build time.
var version = "dev"

func main() {
	var (
		pol                             policy.Config
		privileged, protected, impacts  string
		apiURL, teamID                  string
		metricsAddr, probeAddr, certDir string
		leaderElect, showVersion        bool
		pollInterval                    time.Duration
		webhookPort                     int
		operatorUser                    string
	)
	flag.StringVar(&pol.ClusterID, "cluster-id", os.Getenv("GREMLIN_CLUSTER_ID"), "this cluster's ID in Gremlin (required)")
	flag.StringVar(&teamID, "team-id", os.Getenv("GREMLIN_TEAM_ID"), "Gremlin team ID")
	flag.StringVar(&apiURL, "api-url", gremlin.DefaultBaseURL, "Gremlin API base URL")
	flag.StringVar(&privileged, "privileged-namespaces", "", "comma-separated namespaces whose experiments are unrestricted")
	flag.StringVar(&protected, "protected-namespaces", "openshift-*,kube-*,default", "comma-separated namespace globs tenant experiments may never target")
	flag.StringVar(&impacts, "allowed-impacts", "", "comma-separated impact types tenants may run (empty: all)")
	flag.DurationVar(&pol.MaxDuration, "max-duration", 30*time.Minute, "longest a tenant attack may run before it is halted (0: no limit)")
	flag.IntVar(&pol.MaxPercentage, "max-percentage", 0, "most a tenant may set targetDefinition.strategy.percentage to (0: no cap)")
	flag.DurationVar(&pollInterval, "poll-interval", 15*time.Second, "how often running attacks are checked in Gremlin")
	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8080", "metrics endpoint address (0 to disable)")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "health probe address")
	flag.StringVar(&certDir, "webhook-cert-dir", "/tmp/k8s-webhook-server/serving-certs", "directory with the webhook's tls.crt and tls.key")
	flag.IntVar(&webhookPort, "webhook-port", 9443, "webhook port")
	flag.BoolVar(&leaderElect, "leader-elect", true, "use leader election so only one replica runs attacks")
	flag.BoolVar(&showVersion, "version", false, "print the version and exit")
	flag.StringVar(&operatorUser, "operator-user", os.Getenv("OPERATOR_USER"), "the operator's own username, system:serviceaccount:<namespace>:<name>")
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	if showVersion {
		fmt.Println(version)
		return
	}
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	log := ctrl.Log.WithName("setup")

	pol.PrivilegedNamespaces = split(privileged)
	pol.ProtectedNamespaces = split(protected)
	pol.AllowedImpacts = split(impacts)
	if err := pol.Validate(); err != nil {
		fail(log.Error, err, "invalid policy")
	}
	if operatorUser == "" {
		fail(log.Error, errors.New("--operator-user is not set"), "missing operator identity")
	}
	apiKey := os.Getenv("GREMLIN_API_KEY")
	if apiKey == "" {
		fail(log.Error, errors.New("GREMLIN_API_KEY is not set"), "missing Gremlin credentials")
	}

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		fail(log.Error, err, "scheme")
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		fail(log.Error, err, "scheme")
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: metricsAddr},
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         leaderElect,
		LeaderElectionID:       "chaos-operator.chaos.opentooling.io",
		WebhookServer:          webhook.NewServer(webhook.Options{Port: webhookPort, CertDir: certDir}),
	})
	if err != nil {
		fail(log.Error, err, "creating manager")
	}

	if err := (&controller.Reconciler{
		Client:       mgr.GetClient(),
		APIReader:    mgr.GetAPIReader(),
		Recorder:     mgr.GetEventRecorderFor("chaos-operator"),
		Policy:       &pol,
		Gremlin:      gremlin.New(apiURL, apiKey, teamID),
		PollInterval: pollInterval,
	}).SetupWithManager(mgr); err != nil {
		fail(log.Error, err, "creating controller")
	}

	mgr.GetWebhookServer().Register(gxwebhook.Path, &webhook.Admission{
		Handler: &gxwebhook.Admitter{Policy: &pol, Client: mgr.GetClient(), OperatorUser: operatorUser},
	})

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		fail(log.Error, err, "health check")
	}
	if err := mgr.AddReadyzCheck("readyz", mgr.GetWebhookServer().StartedChecker()); err != nil {
		fail(log.Error, err, "ready check")
	}

	log.Info("starting", "version", version, "cluster", pol.ClusterID,
		"privileged", pol.PrivilegedNamespaces, "protected", pol.ProtectedNamespaces, "maxDuration", pol.MaxDuration)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		fail(log.Error, err, "manager stopped")
	}
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func fail(logError func(error, string, ...any), err error, msg string) {
	logError(err, msg)
	os.Exit(1)
}
