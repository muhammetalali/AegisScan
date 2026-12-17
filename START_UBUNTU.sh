#!/bin/sh
# Start the isolated development/lab stack. Production uses the documented overlay.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT/aegis-platform"

if [ ! -r /etc/os-release ]; then
  echo "Ubuntu/Debian Linux is required; /etc/os-release is missing." >&2
  exit 1
fi
. /etc/os-release
case "${ID:-}" in
  ubuntu|debian) ;;
  *) echo "Supported hosts: Ubuntu or Debian; got ${ID:-unknown}." >&2; exit 1 ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker Engine is required. See README_UBUNTU.md before continuing." >&2
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "The Docker Compose plugin is required (docker compose)." >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "Docker is not accessible. Start it and grant this user access, then retry." >&2
  exit 1
fi

if [ ! -f backend/.env ]; then
  cp backend/.env.example backend/.env
  echo "Created backend/.env from the development example; no production secrets were generated."
fi

# The Compose defaults connect containers to postgres/redis service names and
# permit only the built-in single-label lab target in this development stack.
docker compose up -d --build
docker compose ps

echo "Development UI: http://localhost"
echo "Review logs with: cd '$ROOT/aegis-platform' && docker compose logs --tail=100"
echo "Run only against the built-in lab or another explicitly authorized target."
