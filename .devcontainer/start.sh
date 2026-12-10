#!/bin/bash
# Starts CyberGuard inside GitHub Codespaces.
cd "$(dirname "$0")/.."

echo "Waiting for MySQL to be ready..."
until (echo > /dev/tcp/127.0.0.1/3306) 2>/dev/null; do sleep 2; done
echo "MySQL is ready."

# First run only: create the admin account if the details were given.
if [ -z "$ADMIN_USERNAME" ]; then
    read -p "Admin username (press Enter to skip if already created): " ADMIN_USERNAME
    if [ -n "$ADMIN_USERNAME" ]; then
        read -s -p "Admin password (min 8 characters): " ADMIN_PASSWORD
        echo
    fi
    export ADMIN_USERNAME ADMIN_PASSWORD
fi

sh run.sh
