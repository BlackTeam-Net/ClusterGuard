#!/bin/sh
set -eu

: "${GITHUB_SHA:?Missing commit SHA}"
: "${GITHUB_RUN_ID:?Missing run ID}"
: "${REGISTRY_USERNAME:?Configure the REGISTRY_USERNAME Actions secret}"
: "${REGISTRY_TOKEN:?Configure the REGISTRY_TOKEN Actions secret}"
: "${KUBERNETES_SERVICE_HOST:?Runner must have in-cluster Kubernetes access}"
: "${KUBERNETES_SERVICE_PORT:?Runner must have in-cluster Kubernetes access}"
case "$GITHUB_SHA" in *[!0-9a-f]*|'') echo "Invalid commit SHA" >&2; exit 1;; esac
test "${#GITHUB_SHA}" -eq 40
case "$GITHUB_RUN_ID" in *[!0-9]*|'') echo "Invalid run ID" >&2; exit 1;; esac
attempt=${GITHUB_RUN_ATTEMPT:-1}
case "$attempt" in *[!0-9]*|'') echo "Invalid run attempt" >&2; exit 1;; esac
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"

tmp=$(mktemp -d)
pod="clusterguard-build-$GITHUB_RUN_ID-$attempt"
created=false
cleanup() {
    if [ "$created" = true ]; then
        "$tmp/kubectl" --kubeconfig="$tmp/kubeconfig" -n dev delete pod "$pod" --ignore-not-found --wait=false >/dev/null || echo "Warning: build pod cleanup failed" >&2
    fi
    rm -f "$tmp/kubeconfig" "$tmp/kubectl"
    rmdir "$tmp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

wget -q -O "$tmp/kubectl" https://dl.k8s.io/release/v1.37.3/bin/linux/amd64/kubectl
printf '%s  %s\n' 9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c "$tmp/kubectl" | sha256sum -c -
chmod 700 "$tmp/kubectl"
umask 077
cat > "$tmp/kubeconfig" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: cluster
  cluster:
    certificate-authority: /var/run/secrets/kubernetes.io/serviceaccount/ca.crt
    server: https://kubernetes.default.svc
users:
- name: runner
  user:
    tokenFile: /var/run/secrets/kubernetes.io/serviceaccount/token
contexts:
- name: runner
  context:
    cluster: cluster
    user: runner
    namespace: dev
current-context: runner
EOF
kube() { "$tmp/kubectl" --kubeconfig="$tmp/kubeconfig" -n dev "$@"; }

for verb in create get list watch delete; do
    if ! kube auth can-i "$verb" pods --quiet --request-timeout=15s; then
        echo "Cannot verify permission to $verb pods in dev; check runner RBAC and API access" >&2
        exit 1
    fi
done
for verb in get create; do
    if ! kube auth can-i "$verb" pods --subresource=exec --quiet --request-timeout=15s; then
        echo "Cannot verify permission to $verb pods/exec in dev; check runner RBAC and API access" >&2
        exit 1
    fi
done

kube create -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $pod
  labels:
    app: clusterguard-image-build
spec:
  restartPolicy: Never
  activeDeadlineSeconds: 1800
  automountServiceAccountToken: false
  nodeSelector:
    kubernetes.io/arch: amd64
  securityContext:
    seccompProfile:
      type: RuntimeDefault
  containers:
  - name: kaniko
    image: ghcr.io/kaniko-build/dist/osscontainertools-kaniko/executor@sha256:0f55c00346263222949971f8b7c8a3a2b00806919e5bb8f689018a1e52ee5e32
    command: ["/busybox/sh", "-c", "sleep 1800"]
    securityContext:
      runAsUser: 0
      privileged: false
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
        add: ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"]
    resources:
      requests:
        cpu: 250m
        memory: 512Mi
      limits:
        cpu: "2"
        memory: 2Gi
    volumeMounts:
    - name: workspace
      mountPath: /workspace
  volumes:
  - name: workspace
    emptyDir:
      sizeLimit: 2Gi
EOF
created=true
kube wait --for=condition=Ready "pod/$pod" --timeout=180s
git archive "$GITHUB_SHA" | kube exec -i "$pod" -- /busybox/tar -xf - -C /workspace

auth=$(printf '%s:%s' "$REGISTRY_USERNAME" "$REGISTRY_TOKEN" | base64 | tr -d '\n')
printf '{"auths":{"git.int.blackteam.net":{"auth":"%s"}}}' "$auth" |
    kube exec -i "$pod" -- /busybox/sh -c 'umask 077; mkdir -p /kaniko/.docker; cat > /kaniko/.docker/config.json'
unset auth REGISTRY_USERNAME REGISTRY_TOKEN

image="git.int.blackteam.net/blackteam.net/clusterguard"
kube exec "$pod" -- /kaniko/executor --context=dir:///workspace --dockerfile=/workspace/Dockerfile \
    "--destination=$image:sha-$GITHUB_SHA" "--destination=$image:main" \
    "--label=org.opencontainers.image.revision=$GITHUB_SHA" \
    --digest-file=/workspace/image-digest
digest=$(kube exec "$pod" -- /busybox/cat /workspace/image-digest)
case "$digest" in sha256:*) ;; *) echo "Invalid image digest" >&2; exit 1;; esac
hex=${digest#sha256:}
case "$hex" in *[!0-9a-f]*|'') echo "Invalid image digest" >&2; exit 1;; esac
test "${#hex}" -eq 64
echo "Published $image@$digest (tags sha-$GITHUB_SHA and main)"
