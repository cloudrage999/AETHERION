# Documentation builds and the build sandbox

AETHERION builds documentation from your repositories (CAP-CQS-017) on an isolated build service
(CAP-DEL-016). Repository content is treated as untrusted code: Sphinx runs `conf.py`, Doxygen
runs input filters, MkDocs loads plugins. All of that runs only inside a sandbox on a build host,
never in the control plane and never with credentials.

Tested by `internal/api/docbuild_e2e_test.go#TestDocBuilds` (a real Gitea repository, real
Docker sandbox, all five tools, a hostile `conf.py`, a build that never ends) and
`providers/docker/build_test.go#TestLiveSandboxBuild` (network, root filesystem, capabilities,
process and memory limits, deadline, refused links, nothing left behind).

## Tools

| `tool` | Runs | Default `path` | Output |
|---|---|---|---|
| `sphinx` | `sphinx-build -b html` | `docs` | `html/` |
| `doxygen` | `doxygen` with the repository's `Doxyfile` (or `INPUT=. RECURSIVE=YES`), HTML only, Graphviz graphs on | `.` | `html/` |
| `mkdocs` | `mkdocs build` with `PATH/mkdocs.yml` | `.` | `html/` |
| `graphviz` | `dot -Tsvg` for every `.dot`/`.gv` file under the path | `.` | `html/**.svg` |
| `c4` | Structurizr CLI: `PATH/workspace.dsl` exported to Graphviz and rendered as SVG, one per view | `.` | `html/*.svg` |

The commands are fixed by AETHERION; a request chooses the tool and the directory, never a
command line. The tools come from the image you name in the request. Build it from
[`deploy/images/docs-tools`](../../deploy/images/docs-tools/Dockerfile) (Ubuntu 24.04 packages:
Doxygen 1.9, Graphviz 2.43, Sphinx 7.2, MkDocs 1.5; Structurizr CLI 2025.11.09 pinned by
checksum) and push it to a registry your build hosts can pull from.

## Running a build

```sh
curl -X POST $AETHER/api/v1/orgs/acme/doc-builds -H "Authorization: Bearer $T" -d '{
  "tool": "sphinx", "git_connection_id": "…", "repository": "acme/widget", "ref": "main",
  "builder_connection_id": "…", "image": "registry.example.com/aetherion/docs-tools:1"}'
```

`git_connection_id` is a `git` connection to the server holding the repository;
`builder_connection_id` is a `docker` connection to a build host. A worker in the **`builds`
pool** does the work: it fetches the branch or tag (shallow, in memory, into a tree of regular
files: symlinks and submodules are left out, nothing is checked out or executed), runs the tool in
the sandbox, and uploads the site to the control plane, which checks its SHA-256 and size.
`GET /doc-builds/{id}` shows the commit, the log (last 256 KiB), the image digest and the
sandbox settings; `GET /doc-builds/{id}/site` downloads the site as a gzip tar, after checking it
against the recorded checksum. Each finished build writes an evidence bundle (`doc_build`).
Permissions: `quality:write` to start, `quality:read` to read.

Run the `builds` pool only on dedicated build hosts: add it to `AETHER_WORKER_POOLS` of a worker
that has a Docker connection to the host, and leave it out of the default workers.

## The sandbox

Every build gets a fresh volume and container, removed afterwards whatever happens:

- **No network** (`NetworkMode: none`, networking disabled).
- **No credentials:** the Git token is used by the worker to fetch the tree and never enters the
  container; the environment holds only `HOME` and `TMPDIR`; there is no `.git` directory.
- **Unprivileged:** user `65534` (nobody), all capabilities dropped, `no-new-privileges`, not
  privileged.
- **Read-only root filesystem;** only `/work` (the tree and the output directory) and a 256 MiB
  `/tmp` are writable.
- **Limits:** memory without swap (default 1 GiB, at most 16 GiB), 2 CPUs, 512 processes,
  4096 open files, no core dumps, a deadline (default 15 minutes, at most 2 hours) after which
  the container is killed and the build fails. The site is at most 512 MiB.
- The source archive may contain only regular files and directories; links, devices and paths
  that leave the tree are refused before anything runs.

## Limits

- The sandbox is a Docker container on the build host, so its isolation is the kernel's; use a
  dedicated build host (or a VM per build host), and a rootless or user-namespaced Docker engine
  where you can. gVisor or Kata runtimes are not configured by AETHERION.
- The Docker connection to a build host is root on that host (`allow_local_socket` or mutual TLS).
- Builds cannot fetch anything: Sphinx extensions, MkDocs plugins and themes must be in the image.
- Only documentation builds use the sandbox in this release; general CI pipelines run in your CI
  system (Jenkins, GitHub Actions, GitLab CI) and report to AETHERION.
- Sites are stored unencrypted in the blob store and are not published or served as a website.
