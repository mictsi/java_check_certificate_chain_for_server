# Build and run ServerCertChecker

param(
    [string]$host = "example.com",
    [int]$port = 443,
    [switch]$verbose
)

$verboseArg = $false
if ($verbose) { $verboseArg = '-verbose' }

javac -d out src/ServerCertChecker.java
if ($LASTEXITCODE -ne 0) { Write-Error "Compilation failed"; exit 1 }

if ($verbose) {
    java -cp out ServerCertChecker $host $port -verbose
} else {
    java -cp out ServerCertChecker $host $port
}
