#!/bin/sh
# =============================================================================
# dev-build.sh - full local build with the portable toolchain (Windows)
#
# Usage (from Git Bash, anywhere inside the repo):
#   sh scripts/dev-build.sh
#
# Toolchain (design doc §8.2, user-approved portable layout):
#   JDK    : D:\HomeWork\_tools\jdk21   (Git Bash: /d/HomeWork/_tools/jdk21)
#   Maven  : D:\HomeWork\_tools\maven   (Git Bash: /d/HomeWork/_tools/maven)
#
# Runs a FULL build including unit tests (-DskipTests=false).
# =============================================================================
set -eu

# Git Bash (MSYS) path form of D:\HomeWork\_tools\jdk21
JAVA_HOME="/d/HomeWork/_tools/jdk21"
MAVEN_HOME="/d/HomeWork/_tools/maven"
export JAVA_HOME
PATH="$JAVA_HOME/bin:$MAVEN_HOME/bin:$PATH"
export PATH

# Build from the project root regardless of the caller's cwd.
cd "$(dirname "$0")/.."

echo "[dev-build] JAVA_HOME=$JAVA_HOME"
java -version
mvn -version
mvn -q package -DskipTests=false
echo "[dev-build] Build finished."