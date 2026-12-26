# Print the operator guide. This is the default recipe.
[default]
help:
    @echo 'Surface operator guide'
    @echo ''
    @echo 'just'
    @echo '    Same text as just help.'
    @echo 'just help'
    @echo '    This guide.'
    @echo 'just --list'
    @echo '    Short index of the same recipes.'
    @echo 'just --help'
    @echo '    just'\''s own flag help, not this guide.'
    @echo ''
    @echo 'just server-dev'
    @echo '    Environment: dev.'
    @echo '    Directory: deployments/.'
    @echo '    Starts: docker compose up, using deployments/docker-compose.yml only.'
    @echo '    That stack is the Connector and the cache.'
    @echo '    The dev token and the dev encryption key are for this local stack only.'
    @echo '    This stack allows 240 requests per source per minute so two'
    @echo '    Surfaces on one machine can poll, connect, and accept.'
    @echo '    Refuses: a second compose file, and it does not start a client.'
    @echo ''
    @echo 'just server-stage'
    @echo '    Environment: stage.'
    @echo '    Directory: the repository root.'
    @echo '    Requires: SURFACE_TURSO_URL, SURFACE_TURSO_TOKEN,'
    @echo '    and SURFACE_ENCRYPTION_KEY, or the matching *_FILE'
    @echo '    variables, in the environment.'
    @echo '    SURFACE_CONNECTOR_TOKEN is an optional network-join token.'
    @echo '    Redis is optional. SURFACE_REDIS=on|off and SURFACE_REDIS_ADDR'
    @echo '    enable or disable it. An empty address leaves Redis off.'
    @echo '    If a required secret is missing, empty, or whitespace, the'
    @echo '    recipe exits before a container starts and names the variable.'
    @echo '    It does not print the value.'
    @echo '    Starts: the Connector image from deployments/Dockerfile.connector.'
    @echo '    Publishes TCP 8080 and UDP 8081. Punch listens on UDP :8081.'
    @echo '    Refuses the local-stack token, Turso token, Redis password,'
    @echo '    and encryption key before a container starts.'
    @echo '    The connector refuses a non-loopback listen without TLS unless'
    @echo '    SURFACE_INSECURE is set. Does not create a git branch.'
    @echo '    If server-dev already holds 8080 or 8081, this start fails and'
    @echo '    leaves that stack running.'
    @echo ''
    @echo 'just server-production'
    @echo '    Environment: production.'
    @echo '    Same inputs, image, ports, and refusals as just server-stage.'
    @echo ''
    @echo 'just surface <key> [listen]'
    @echo '    Environment: dev client only. Not stage and not production.'
    @echo '    Directory: the repository root.'
    @echo '    Starts: go run ./cmd/surface against http://127.0.0.1:8080.'
    @echo '    key is required. listen defaults to 127.0.0.1:9001.'
    @echo '    Uses the documented local-stack connector token.'
    @echo '    Does not build or execute a surface binary.'
    @echo '    A terminal opens a keyboard UI. A pipe keeps the line commands.'
    @echo ''
    @echo 'When invocation, compose, health, readiness, local-stack credentials,'
    @echo 'punch, relay, or these recipes change, update this guide, the README'
    @echo 'run section, and deployments/README.md in the same change.'

# Start the local Connector and cache.
server-dev:
    cd "{{justfile_directory()}}/deployments" && docker compose up

# Start the stage Connector. Requires the SURFACE_* connector secrets.
server-stage:
    @just --quiet server-image stage

# Start the production Connector. Requires the SURFACE_* connector secrets.
server-production:
    @just --quiet server-image production

# Dev client from source. key is required. listen defaults to 127.0.0.1:9001.
surface key listen='127.0.0.1:9001':
    #!/usr/bin/env bash
    set -euo pipefail
    cd "{{justfile_directory()}}"
    if [ -z {{quote(key)}} ]; then
        echo "surface: key is required" >&2
        exit 1
    fi
    export SURFACE_CONNECTOR_TOKEN="${SURFACE_CONNECTOR_TOKEN:-dev}"
    exec go run ./cmd/surface http://127.0.0.1:8080 {{quote(key)}} {{quote(listen)}}

[private]
server-image env:
    #!/usr/bin/env bash
    set -euo pipefail
    name="{{env}}"
    missing=0
    trim() {
        local value="$1"
        value="${value#"${value%%[![:space:]]*}"}"
        value="${value%"${value##*[![:space:]]}"}"
        printf '%s' "$value"
    }
    require_secret() {
        local var="$1"
        local file_var="${var}_FILE"
        local value file
        value="$(trim "${!var-}")"
        file="$(trim "${!file_var-}")"
        if [ -n "$value" ] && [ -n "$file" ]; then
            printf '%s: %s and %s cannot both be set\n' "$name" "$var" "$file_var" >&2
            missing=1
            return
        fi
        if [ -z "$value" ] && [ -z "$file" ]; then
            printf '%s: %s is required\n' "$name" "$var" >&2
            missing=1
        fi
    }
    require_secret SURFACE_TURSO_URL
    require_secret SURFACE_TURSO_TOKEN
    require_secret SURFACE_ENCRYPTION_KEY
    resolved_secret() {
        local var="$1"
        local file_var="${var}_FILE"
        local value file raw
        value="$(trim "${!var-}")"
        if [ -n "$value" ]; then
            printf '%s' "$value"
            return
        fi
        file="$(trim "${!file_var-}")"
        if [ -z "$file" ] || [ ! -r "$file" ]; then
            return
        fi
        raw="$(cat "$file")"
        printf '%s' "$(trim "$raw")"
    }
    refuse_dev_secret() {
        local var="$1"
        local banned="$2"
        local value
        value="$(resolved_secret "$var")"
        if [ -n "$value" ] && [ "$value" = "$banned" ]; then
            printf '%s: %s is a local-stack value\n' "$name" "$var" >&2
            missing=1
        fi
    }
    refuse_dev_secret SURFACE_CONNECTOR_TOKEN dev
    refuse_dev_secret SURFACE_TURSO_TOKEN dev
    refuse_dev_secret SURFACE_REDIS_PASSWORD dev-redis
    refuse_dev_secret SURFACE_ENCRYPTION_KEY ZGV2LXN1cmZhY2Uta2V5LWRldi1zdXJmYWNlLWtleSE=
    if [ "$missing" -ne 0 ]; then
        exit 1
    fi
    root="{{justfile_directory()}}"
    docker build -f "$root/deployments/Dockerfile.connector" -t "surface-connector:$name" "$root"
    docker run --rm --name "surface-connector-$name" \
        -p 8080:8080 -p 8081:8081/udp \
        -e SURFACE_TURSO_URL \
        -e SURFACE_TURSO_URL_FILE \
        -e SURFACE_TURSO_TOKEN \
        -e SURFACE_TURSO_TOKEN_FILE \
        -e SURFACE_ENCRYPTION_KEY \
        -e SURFACE_ENCRYPTION_KEY_FILE \
        -e SURFACE_CONNECTOR_TOKEN \
        -e SURFACE_CONNECTOR_TOKEN_FILE \
        -e SURFACE_REDIS \
        -e SURFACE_REDIS_ADDR \
        -e SURFACE_REDIS_ADDR_FILE \
        -e SURFACE_REDIS_PASSWORD \
        -e SURFACE_REDIS_PASSWORD_FILE \
        -e SURFACE_INSECURE \
        -e SURFACE_TLS_CERT \
        -e SURFACE_TLS_KEY \
        -e SURFACE_PUNCH_ADDR=:8081 \
        "surface-connector:$name"
