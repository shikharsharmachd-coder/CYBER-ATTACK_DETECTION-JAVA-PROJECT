#!/bin/sh
# Compiles and starts CyberGuard on Mac / Linux.
# Set DB_USER and DB_PASSWORD first (and ADMIN_USERNAME / ADMIN_PASSWORD the first time).
set -e
mkdir -p out
javac -d out -cp "lib/*" src/*.java
java -cp "out:lib/*" Server
