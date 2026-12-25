{{- define "ala.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ala.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "ala.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "ala.selector" -}}
app.kubernetes.io/name: {{ include "ala.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "ala.labels" -}}
{{ include "ala.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "ala.image" -}}
{{ printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) | quote }}
{{- end -}}

{{/* One Deployment. Call with (dict "root" $ "role" "api" "replicas" 1 "args" (list ...) "w" <values> "pvc" "") */}}
{{- define "ala.deployment" -}}
{{- $root := .root -}}
{{- $w := .w -}}
{{- $hpa := and $w.autoscaling $w.autoscaling.enabled $root.Values.scaleOut.enabled -}}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "ala.fullname" $root }}-{{ .role }}
  labels:
    {{- include "ala.labels" $root | nindent 4 }}
    app.kubernetes.io/component: {{ .role }}
spec:
  {{- if not $hpa }}
  replicas: {{ .replicas }}
  {{- end }}
  {{- if .pvc }}
  strategy:
    type: Recreate                # one engine per store: never two pods at once
  {{- end }}
  selector:
    matchLabels:
      {{- include "ala.selector" $root | nindent 6 }}
      app.kubernetes.io/component: {{ .role }}
  template:
    metadata:
      labels:
        {{- include "ala.selector" $root | nindent 8 }}
        app.kubernetes.io/component: {{ .role }}
      annotations:
        checksum/config: {{ include (print $root.Template.BasePath "/configmap.yaml") $root | sha256sum }}
    spec:
      serviceAccountName: {{ include "ala.fullname" $root }}
      automountServiceAccountToken: false
      terminationGracePeriodSeconds: 60
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      {{- with $root.Values.imagePullSecrets }}
      imagePullSecrets:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      containers:
        - name: ala
          image: {{ include "ala.image" $root }}
          imagePullPolicy: {{ $root.Values.image.pullPolicy }}
          args:
            {{- toYaml .args | nindent 12 }}
          env:
            - name: ALA__SECURITY__MASTER_KEY
              value: file:/run/secrets/ala/master-key
            {{- if and (eq .role "api") $root.Values.api.tls.secretName }}
            - name: ALA__API__TLS_CERT
              value: /run/tls/tls.crt
            - name: ALA__API__TLS_KEY
              value: /run/tls/tls.key
            {{- end }}
            {{- with $root.Values.extraEnv }}
            {{- toYaml . | nindent 12 }}
            {{- end }}
          {{- if eq .role "api" }}
          ports:
            - name: api
              containerPort: 8443
          readinessProbe:
            httpGet:
              path: /api/v1/health
              port: api
              scheme: {{ ternary "HTTPS" "HTTP" (not (empty $root.Values.api.tls.secretName)) }}
            periodSeconds: 10
          livenessProbe:
            httpGet:
              path: /api/v1/health
              port: api
              scheme: {{ ternary "HTTPS" "HTTP" (not (empty $root.Values.api.tls.secretName)) }}
            initialDelaySeconds: 60
            periodSeconds: 20
          {{- end }}
          resources:
            {{- toYaml $w.resources | nindent 12 }}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          volumeMounts:
            - name: config
              mountPath: /etc/ala
              readOnly: true
            - name: secrets
              mountPath: /run/secrets/ala
              readOnly: true
            - name: data
              mountPath: /var/lib/ala
            - name: tmp
              mountPath: /tmp
            {{- if and (eq .role "api") $root.Values.api.tls.secretName }}
            - name: tls
              mountPath: /run/tls
              readOnly: true
            {{- end }}
      volumes:
        - name: config
          configMap:
            name: {{ include "ala.fullname" $root }}
        - name: secrets
          secret:
            secretName: {{ $root.Values.secrets.existingSecret }}
            defaultMode: 0440
        - name: data
          {{- if .pvc }}
          persistentVolumeClaim:
            claimName: {{ .pvc }}
          {{- else }}
          emptyDir:
            sizeLimit: 5Gi
          {{- end }}
        - name: tmp
          emptyDir:
            medium: Memory
            sizeLimit: 256Mi
        {{- if and (eq .role "api") $root.Values.api.tls.secretName }}
        - name: tls
          secret:
            secretName: {{ $root.Values.api.tls.secretName }}
            defaultMode: 0440
        {{- end }}
      {{- with $root.Values.nodeSelector }}
      nodeSelector:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $root.Values.tolerations }}
      tolerations:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $root.Values.affinity }}
      affinity:
        {{- toYaml . | nindent 8 }}
      {{- end }}
{{- end -}}
