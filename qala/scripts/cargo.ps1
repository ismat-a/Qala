# Cargo'yu Docker'daki qala-dev imajında çalıştırır; Windows'a Rust kurmak gerekmez.
#   ./scripts/cargo.ps1 check --workspace
#   ./scripts/cargo.ps1 test --workspace        (DATABASE_URL ortam değişkeni varsa iletilir)
#   ./scripts/cargo.ps1 lint                     (`--` gerektiren komutlar için takma adlar: .cargo/config.toml;
#                                                 PowerShell `--`'yi yutar, gerekirse '--' tırnakla yazılır)
# İmaj:  docker build -t qala-dev -f deploy/dev.Dockerfile deploy
# target ve kayıt önbelleği adlandırılmış volume'larda tutulur (bind mount yavaş).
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
