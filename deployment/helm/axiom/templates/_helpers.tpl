{{- define "axiom.labels" -}}
app.kubernetes.io/name: axiom
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "axiom.selector" -}}
app.kubernetes.io/name: axiom
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "axiom.image" -}}
{{- $img := index .root.Values.image .name -}}
{{- $repo := required (printf "image.%s.repository is required" .name) $img.repository -}}
{{- $digest := required (printf "image.%s.digest is required (images are pinned by digest)" .name) $img.digest -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $digest) -}}
{{- fail (printf "image.%s.digest must be sha256:<64 hex>" .name) -}}
{{- end -}}
{{- printf "%s@%s" $repo $digest -}}
{{- end -}}

{{/* Validation shared by every workload; fails the render on unsafe or incomplete values. */}}
{{- define "axiom.validate" -}}
{{- $v := .Values -}}
{{- if not (regexMatch "^[a-z0-9_-]{1,63}$" (required "deploymentId is required" $v.deploymentId)) -}}
{{- fail "deploymentId must be lowercase [a-z0-9_-]{1,63}" -}}
{{- end -}}
{{- if hasPrefix "local-" $v.profile -}}
{{- fail "local-* profiles are for docker compose only; use staging-*, production-gcp or byoc-*" -}}
{{- end -}}
{{- if not (has $v.isolation (list "pooled" "silo" "byoc")) -}}
{{- fail "isolation must be pooled, silo or byoc" -}}
{{- end -}}
{{- if ne (hasPrefix "byoc-" $v.profile) (eq $v.isolation "byoc") -}}
{{- fail "isolation byoc is required for, and only for, byoc-* profiles" -}}
{{- end -}}
{{- if and (eq $v.isolation "silo") (not (regexMatch "^[0-9a-f-]{36}$" $v.siloTenant)) -}}
{{- fail "siloTenant (UUID) is required when isolation=silo" -}}
{{- end -}}
{{- if not (hasPrefix "https://" (required "config.oidcIssuer is required" $v.config.oidcIssuer)) -}}
{{- fail "config.oidcIssuer must be https" -}}
{{- end -}}
{{- if and (hasPrefix "byoc-" $v.profile) (eq $v.config.telemetryMode "full") -}}
{{- fail "BYOC deployments allow only restricted or off telemetry" -}}
{{- end -}}
{{- if and $v.ingress.enabled (not $v.ingress.tlsSecretName) -}}
{{- fail "ingress.tlsSecretName is required: TLS is mandatory" -}}
{{- end -}}
{{- if not (has (toString $v.networkPolicy.gkeMetadataServer) (list "auto" "on" "off")) -}}
{{- fail "networkPolicy.gkeMetadataServer must be auto, on or off" -}}
{{- end -}}
{{- range (splitList "," (toString $v.config.trustedProxyCidrs)) -}}
{{- if hasSuffix "/0" (trim .) -}}
{{- fail "config.trustedProxyCidrs must not contain a /0 network (it would trust every client)" -}}
{{- end -}}
{{- end -}}
{{- if not (has (toString $v.config.forwardedHeader) (list "x-forwarded-for" "forwarded")) -}}
{{- fail "config.forwardedHeader must be x-forwarded-for or forwarded" -}}
{{- end -}}
{{- end -}}

{{/* "true" when the GKE metadata-server egress is opened for server and worker. */}}
{{- define "axiom.gkeMetadataEnabled" -}}
{{- $m := toString .Values.networkPolicy.gkeMetadataServer -}}
{{- if or (eq $m "on") (and (eq $m "auto") (eq .Values.profile "byoc-gcp")) -}}true{{- end -}}
{{- end -}}

{{- define "axiom.np.gkeMetadata" -}}
# GKE metadata server (Workload Identity Federation for GKE).
- to:
    - ipBlock: { cidr: 169.254.169.252/32 }
  ports:
    - { protocol: TCP, port: 988 }
- to:
    - ipBlock: { cidr: 169.254.169.254/32 }
  ports:
    - { protocol: TCP, port: 80 }
{{- end -}}

{{/* Non-secret environment shared by server, worker and migrations. */}}
{{- define "axiom.env" -}}
- name: AXIOM_PROFILE
  value: {{ .Values.profile | quote }}
- name: AXIOM_DEPLOYMENT_ID
  value: {{ .Values.deploymentId | quote }}
- name: AXIOM_ISOLATION
  value: {{ .Values.isolation | quote }}
{{- if eq .Values.isolation "silo" }}
- name: AXIOM_SILO_TENANT
  value: {{ .Values.siloTenant | quote }}
{{- end }}
- name: AXIOM_OIDC_ISSUER
  value: {{ .Values.config.oidcIssuer | quote }}
- name: AXIOM_OIDC_AUDIENCE
  value: {{ .Values.config.oidcAudience | quote }}
{{- with .Values.config.oidcJwksUrl }}
- name: AXIOM_OIDC_JWKS_URL
  value: {{ . | quote }}
{{- end }}
- name: AXIOM_OIDC_ALLOWED_ALGS
  value: {{ .Values.config.oidcAllowedAlgs | quote }}
{{- with .Values.config.telemetryMode }}
- name: AXIOM_TELEMETRY_MODE
  value: {{ . | quote }}
{{- end }}
{{- with .Values.config.controlPlaneUrl }}
- name: AXIOM_CONTROL_PLANE_URL
  value: {{ . | quote }}
{{- end }}
{{- with .Values.config.cloudRegion }}
- name: AXIOM_CLOUD_REGION
  value: {{ . | quote }}
{{- end }}
- name: AXIOM_BINDING_KEY_ID
  value: {{ .Values.config.bindingKeyId | quote }}
- name: AXIOM_BINDING_KEY_FILE
  value: /run/secrets/axiom/binding-key
- name: AXIOM_ADMIN_ADDR
  value: "0.0.0.0:9090"
- name: AXIOM_DATABASE_URL_FILE
  value: /run/secrets/axiom/database-url
{{- end -}}

{{- define "axiom.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ .uid }}
runAsGroup: {{ .uid }}
fsGroup: {{ .uid }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "axiom.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
privileged: false
capabilities:
  drop: ["ALL"]
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/* Secrets as files (M0.5; checkov CKV_K8S_35): the listed keys of the runtime Secret, mounted
read-only at /run/secrets/axiom with mode 0440. axiom-config reads `*_FILE` variants and refuses
files other users may read. Call with (dict "root" . "keys" (list ...)). */}}
{{- define "axiom.secretsVolume" -}}
- name: secrets
  secret:
    secretName: {{ .root.Values.secrets.existingSecret }}
    defaultMode: 0440
    items:
      {{- range .keys }}
      - key: {{ . }}
        path: {{ . }}
      {{- end }}
{{- end -}}

{{- define "axiom.np.dns" -}}
- to:
    - namespaceSelector:
        matchLabels:
          {{- toYaml .dns.namespaceLabels | nindent 10 }}
      podSelector:
        matchLabels:
          {{- toYaml .dns.podLabels | nindent 10 }}
  ports:
    - { protocol: UDP, port: 53 }
    - { protocol: TCP, port: 53 }
{{- end -}}
{{- define "axiom.np.cidrs" -}}
{{- range . }}
- to:
    - ipBlock: { cidr: {{ .cidr }} }
  ports:
    - { protocol: TCP, port: {{ .port }} }
{{- end }}
{{- end -}}
