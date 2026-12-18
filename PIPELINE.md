# Image publishing

`.forgejo/workflows/image.yml` builds only on pushes to `main`. It checks out the exact commit using the
short-lived Forgejo repository token, then creates a temporary Kaniko pod in
`dev` to build the Dockerfile and push:

```
git.int.blackteam.net/blackteam.net/clusterguard:sha-<full-commit-sha>
git.int.blackteam.net/blackteam.net/clusterguard:main
```

The job prints the pushed `git.int.blackteam.net/blackteam.net/clusterguard@sha256:...`
reference. GitOps tracks the `main` tag with a pinned digest so Renovate can
propose updates; verify each proposed digest and its source commit before
merging. Forgejo does not
guarantee tag immutability here: a rebuild or another publisher could overwrite
the commit tag. The digest is content-addressed. The workflow does not modify
GitOps or deploy workloads.

## Setup

1. Enable Actions on this repository and make the existing `ubuntu-latest:host`
   runner available. Only trusted maintainers should push `main`: host-mode
   jobs share the runner's service account and filesystem.
2. In repository Actions secrets, set `REGISTRY_USERNAME` and `REGISTRY_TOKEN`
   to an organization-authorized publisher identity and a token with package
   write access. The automatic repository token is limited to repository
   interactions and is not assumed to permit package pushes. Forgejo's
   Authorized Integrations provide short-lived bearer credentials, but their
   compatibility with this Kaniko registry-login flow has not been verified.
   Never commit credentials or use the LiteLLM credential.
3. Ensure the `forgejo-runner` service account can create, get, list, watch and
   delete pods and get and create `pods/exec` in `dev`. The job checks these
   permissions before creating a build pod. The job downloads checksum-pinned
   `kubectl` v1.37.3, matching the current GitOps K3s upgrade-plan target; the
   runner and build pod need network access to the Kubernetes API, Forgejo,
   GitHub (pinned zsmith source), the Kaniko and base-image registries, and the
   Ubuntu package repositories.
4. Verify the package's visibility after its first successful push. If the
   registry requires authentication for cluster pulls, configure a dedicated
   read-only image pull secret in the workload namespace. A `/v2/` challenge
   alone does not establish whether anonymous pulls work.

The builder has no Docker socket, Kubernetes service-account token, privileged
mode, or host mounts. It runs as container UID 0 because Kaniko must unpack
base images, with privilege escalation disabled, default seccomp and only the
capabilities needed by this Dockerfile. Registry credentials are streamed to
the temporary pod, not embedded in its manifest. The workflow deletes the pod
on exit; if the runner dies unexpectedly, a failed pod may need manual cleanup.
The host-mode runner and permission to create/exec pods remain a broad trust
boundary; use a dedicated isolated runner for untrusted workloads.

The builder is pinned to a maintained Kaniko image digest. The image build
currently targets linux/amd64; pin or rebuild the builder digest when updating
it. Build output and registry authorization are visible in the Forgejo Actions
run. Credentials, package visibility, registry trust, and the first publish
must be verified on the actual instance.

Run the orchestration checks locally with
`python3 -m unittest discover -s tests -p 'test_publish_image.py'`.
