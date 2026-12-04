{{- define "chaos-operator.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "chaos-operator.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "chaos-operator.selectorLabels" -}}
app.kubernetes.io/name: {{ include "chaos-operator.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "chaos-operator.labels" -}}
{{ include "chaos-operator.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "chaos-operator.secretName" -}}
{{- if .Values.gremlin.existingSecret -}}
{{- .Values.gremlin.existingSecret -}}
{{- else -}}
{{- printf "%s-api-key" (include "chaos-operator.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "chaos-operator.webhookCertSecret" -}}
{{- printf "%s-webhook-tls" (include "chaos-operator.fullname" .) -}}
{{- end -}}

{{/* Protected namespaces: the configured globs plus this release's and the agent's namespace. */}}
{{- define "chaos-operator.protected" -}}
{{- $p := concat .Values.policy.protectedNamespaces (list .Release.Namespace .Values.gremlin.agentNamespace) | compact | uniq -}}
{{- join "," $p -}}
{{- end -}}

{{/* The ConfigMap with extra trusted CAs, if any. */}}
{{- define "chaos-operator.trustedCAConfigMap" -}}
{{- if .Values.trustedCA.openshiftInjected -}}
{{- printf "%s-trusted-ca" (include "chaos-operator.fullname" .) -}}
{{- else -}}
{{- .Values.trustedCA.configMap -}}
{{- end -}}
{{- end -}}

{{/* The key of the CA bundle in that ConfigMap (OpenShift injects ca-bundle.crt). */}}
{{- define "chaos-operator.trustedCAKey" -}}
{{- if .Values.trustedCA.openshiftInjected -}}ca-bundle.crt{{- else -}}{{ .Values.trustedCA.key }}{{- end -}}
{{- end -}}

{{/* JVM options; proxy Basic auth on CONNECT is off in the JDK by default, so it is turned on
     when the proxy has credentials. */}}
{{- define "chaos-operator.javaOptions" -}}
{{- $opts := .Values.javaOptions -}}
{{- if or .Values.proxy.existingSecret (contains "@" .Values.proxy.httpsProxy) -}}
{{- $opts = printf "%s -Djdk.http.auth.tunneling.disabledSchemes=" $opts -}}
{{- end -}}
{{- $opts -}}
{{- end -}}
