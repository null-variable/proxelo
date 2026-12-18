{{- define "proxelo.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "proxelo.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "proxelo.selector" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Gateways run on proxies of their own. */}}
{{- define "proxelo.gatewayProxies" -}}
{{- if and .Values.kubernetes.enabled .Values.kubernetes.gatewayProxies.enabled }}true{{ end -}}
{{- end -}}

{{/* The node port is on for remote proxies, the proxy Deployment or
Gateways' own proxies. */}}
{{- define "proxelo.nodePort" -}}
{{- if or .Values.nodePort.enabled .Values.proxy.deployment.enabled (include "proxelo.gatewayProxies" .) }}true{{ end -}}
{{- end -}}

{{/* Node ID of the proxies the chart runs: listeners of Ingresses bind
there when Gateways have their own. */}}
{{- define "proxelo.sharedNodes" -}}
{{- if .Values.proxy.deployment.enabled }}{{ .Values.proxy.deployment.pool }}{{ else }}{{ include "proxelo.fullname" . }}{{ end -}}
{{- end -}}

{{/* Labels selecting the pods that serve traffic. */}}
{{- define "proxelo.proxySelector" -}}
{{- if .Values.proxy.deployment.enabled -}}
app.kubernetes.io/name: {{ .Chart.Name }}-proxy
app.kubernetes.io/instance: {{ .Release.Name }}
{{- else -}}
{{ include "proxelo.selector" . }}
{{- end -}}
{{- end -}}
