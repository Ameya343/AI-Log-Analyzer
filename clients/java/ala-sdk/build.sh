#!/bin/sh
# Builds build/ala-sdk.jar and runs the self-test. Needs a JDK 21 or newer (built and tested with JDK 25);
# no Maven, Gradle or downloads. Set JAVA_HOME if "javac" on PATH is older.
set -eu
cd "$(dirname "$0")"
BIN="${JAVA_HOME:+$JAVA_HOME/bin/}"
rm -rf build && mkdir -p build/classes build/test-classes
"${BIN}javac" --release 21 -encoding UTF-8 -Xlint:all -Werror -d build/classes src/main/java/ala/sdk/*.java
"${BIN}javac" --release 21 -encoding UTF-8 -Xlint:all -Werror -cp build/classes -d build/test-classes src/test/java/ala/sdk/*.java
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) SEP=";" ;; *) SEP=":" ;; esac
"${BIN}java" -cp "build/classes${SEP}build/test-classes" ala.sdk.SelfTest
"${BIN}jar" --create --file build/ala-sdk.jar --main-class ala.sdk.Cli -C build/classes .
echo "built build/ala-sdk.jar"
