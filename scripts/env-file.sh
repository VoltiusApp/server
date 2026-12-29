# shellcheck shell=bash
# Sourced. Reads one key as compose does: last line wins, surrounding whitespace and quotes stripped.
env_value() {
  local value
  value=$(grep -E "^[[:space:]]*$2[[:space:]]*=" "$1" | tail -n1 | cut -d= -f2-) || true
  value=$(printf '%s' "$value" | sed -E "s/^[[:space:]]+//; s/[[:space:]]+\$//; s/^\"(.*)\"\$/\\1/; s/^'(.*)'\$/\\1/")
  printf '%s' "$value"
}

multi_instances_on() { [ "$(env_value "$1" ALLOW_MULTIPLE_INSTANCES)" = true ]; }
