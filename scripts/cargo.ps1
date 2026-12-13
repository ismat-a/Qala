# Runs cargo in the qala-dev Docker image; no need to install Rust on Windows.
#   ./scripts/cargo.ps1 check --workspace
#   ./scripts/cargo.ps1 test --workspace        (DATABASE_URL is passed through if set)
#   ./scripts/cargo.ps1 lint                     (aliases for commands that need `--`: .cargo/config.toml;
#                                                 PowerShell swallows `--`, quote it as '--' if needed)
# Image: docker build -t qala-dev -f deploy/dev.Dockerfile deploy
# target and the registry cache live in named volumes (bind mounts are slow).
$root = Split-Path -Parent $PSScriptRoot
$envArgs = @()
if ($env:DATABASE_URL) { $envArgs += @('-e', "DATABASE_URL=$($env:DATABASE_URL)") }
docker run --rm `
    --add-host=host.docker.internal:host-gateway `
    -v "${root}:/work" `
    -v qala-cargo-registry:/usr/local/cargo/registry `
    -v qala-cargo-git:/usr/local/cargo/git `
    -v qala-target:/work/target `
    @envArgs `
    qala-dev cargo @args
exit $LASTEXITCODE
