# Builds build/ala-sdk.jar and runs the self-test. Needs a JDK 21 or newer (built and tested with JDK 25);
# no Maven, Gradle or downloads. Set JAVA_HOME if "javac" on PATH is older.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$bin = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME "bin" } else { Split-Path (Get-Command javac).Source }
function Invoke-Tool($name, $toolArgs) {
    & (Join-Path $bin $name) @toolArgs
    if ($LASTEXITCODE -ne 0) { throw "$name failed ($LASTEXITCODE)" }
}
if (Test-Path build) { Remove-Item -Recurse -Force build }
New-Item -ItemType Directory -Force build/classes, build/test-classes | Out-Null
$flags = "--release", "21", "-encoding", "UTF-8", "-Xlint:all", "-Werror"
$main = (Get-ChildItem src/main/java/ala/sdk/*.java).FullName
$test = (Get-ChildItem src/test/java/ala/sdk/*.java).FullName
Invoke-Tool "javac" ($flags + "-d", "build/classes" + $main)
Invoke-Tool "javac" ($flags + "-cp", "build/classes", "-d", "build/test-classes" + $test)
Invoke-Tool "java" @("-cp", "build/classes;build/test-classes", "ala.sdk.SelfTest")
Invoke-Tool "jar" @("--create", "--file", "build/ala-sdk.jar", "--main-class", "ala.sdk.Cli", "-C", "build/classes", ".")
Write-Host "built build/ala-sdk.jar"
