# Toolchain builds: compile and test in the isolated build service

Capabilities: CAP-DEV-008 (toolchain profiles), CAP-DEV-011 (build hosts, SDKs and compilers),
CAP-DEL-003 (build agents) and CAP-EXT-006 (isolated build and packaging service).

`POST /orgs/{org}/builds` compiles and tests one directory of a Git repository with a toolchain
profile. It runs on the same isolated build service as [documentation builds](documentation-builds.md):
a worker in the `builds` pool exports the commit (without `.git` or credentials) and runs the
profile's fixed command in a Docker sandbox on a build host. The build host is a `docker`
connection; any engine the worker can reach can be a build agent.

## Profiles

| Profile | Toolchain (deploy/images/toolchains) | What runs | Artifacts |
|---|---|---|---|
| `c-cpp` | GCC 13, CMake 3.28 | configure, build, `ctest`, `cmake --install` | installed tree, or the top-level executables |
| `java` | OpenJDK 21 | `javac` over `src/main/java`, then every `*Test` class under `src/test/java` with assertions on | `app.jar` |
| `dotnet` | .NET SDK 8 | `dotnet test` when a `*Tests.csproj` exists, then `dotnet publish -c Release` | `bin/` |
| `go` | Go 1.22 | `go vet`, `go test`, `go build -trimpath` of every main package | `bin/` |
| `python` | Python 3.12, pytest | `compileall`, `pytest` when tests exist, then a wheel (`pyproject.toml` or `setup.py`) | the wheel, or a source tarball |
| `node` | Node.js 18, TypeScript 4.8 | `tsc -p .` when `tsconfig.json` exists, `npm test`, `npm pack` | the package tarball |
| `rust` | Rust 1.75, Cargo | `cargo test --release`, `cargo build --release` (offline) | `bin/` |

A compile error or a failing test fails the build (`<profile> exited with code N`) and no
artifact is kept. Commands are fixed per profile; a repository cannot change them, only its own
build files (CMakeLists.txt, package.json scripts, and so on), which run inside the sandbox.

The default memory for toolchain builds is 2048 MB (128 to 16384); the default deadline is 900 s.

## The sandbox

The same isolation as documentation builds: no network, user 65534, read-only root filesystem,
all capabilities dropped, `no-new-privileges`, memory, CPU, process and file limits, and a kill at
the deadline. The source is at `/work/src`, artifacts are collected from `/work/out`, and
`/work/tmp` is a scratch directory on the build volume where compilers can run what they build
(`/tmp` is a small `noexec` tmpfs).

Because there is no network, **dependencies must be vendored**: `vendor/` for Go, `cargo vendor`
for Rust, `node_modules` committed or not needed, a local NuGet feed in `./packages` for .NET
(other NuGet sources are cleared), and pure-standard-library code or vendored wheels for Python.
Maven and Gradle are not run, because they download plugins at build time; the Java profile
compiles with `javac` directly.

## Results and evidence

Each build records the commit, exit code, log, image digest, the isolation applied, the number of
artifact files and the artifact's SHA-256. `GET /orgs/{org}/builds/{id}/artifact` streams the
artifacts as a gzip tar after checking the stored file against that checksum. An evidence bundle
of kind `toolchain_build` keeps the log and summary.

## How it is tested

`TestToolchainBuilds` (internal/api) creates a real Gitea repository with a small project per
profile and builds all seven in a real Docker sandbox: a Go binary, a Rust binary, a CMake
executable whose `ctest` checks its output, a jar whose test class runs, a published .NET 8 app,
a Python wheel after pytest, and an npm package compiled from TypeScript. A branch with a failing
pytest and a TypeScript type error (TS2322) fails both builds and keeps no artifact.

## Limitations

- Toolchain versions are Ubuntu 24.04's packages. Use your own image (the `image` field) for other
  versions; it must provide the same commands.
- No dependency download; no Maven or Gradle; no build caching between builds.
- Artifacts are kept in the control plane's blob store only. Pushing them to a registry is a
  separate delivery step.
