#!/bin/sh
# One-command install (and update) of Veyl on a Linux VM: engine + dashboard behind Caddy, automatic HTTPS.
#
#   curl -fsSL https://raw.githubusercontent.com/franciscogfsm/Veyl/main/scripts/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- veyl.example.com     # your own domain (DNS A record → this VM)
#   ./scripts/install.sh [domain]                             # from a checkout
#
# With no domain, the VM's public IP gets a free hostname: 203-0-113-7.sslip.io resolves to 203.0.113.7.
# Open ports 80/443 first. Safe to re-run: it updates Veyl and keeps .env, so the encryption key
# never changes under a live database. Everything runs inside main(), so a download cut short by
# the network executes nothing.
set -eu

main() {
	sudo=""
	[ "$(id -u)" = 0 ] || sudo="sudo"

	# Inside a checkout: use it as is. Piped from curl: clone to ~/veyl, or update that clone.
	here=$(cd "$(dirname "$0")/.." 2>/dev/null && pwd || true)
	if [ -f "$here/docker-compose.yml" ] && [ -f "$here/scripts/install.sh" ]; then
		cd "$here"
		[ ! -d .git ] || git pull --ff-only || echo "Could not update this checkout (local changes?). Installing it as is."
	else
		dir=${VEYL_DIR:-$HOME/veyl}
		command -v git >/dev/null 2>&1 || { echo "Installing git..."; $sudo apt-get update -qq && $sudo apt-get install -y -qq git; }
		if [ -d "$dir/.git" ]; then
			echo "Updating $dir..."
			git -C "$dir" pull --ff-only
		else
			git clone --depth 1 https://github.com/franciscogfsm/Veyl "$dir"
		fi
		cd "$dir"
	fi

	# Domain: the argument, else the one already installed, else detected from the public IP.
	domain=${1:-}
	[ -n "$domain" ] || [ ! -f .env ] || domain=$(sed -n 's/^VEYL_API_DOMAIN=//p' .env)
	if [ -z "$domain" ]; then
		ip=$(curl -fsS4 --max-time 5 https://api.ipify.org 2>/dev/null || curl -fsS4 --max-time 5 https://ifconfig.me 2>/dev/null || true)
		case "$ip" in *[!0-9.]* | "") fail "Could not detect this machine's public IP. Pass a domain: sh -s -- veyl.example.com" ;; esac
		domain="$(echo "$ip" | tr . -).sslip.io"
		echo "No domain given: using $domain (resolves to $ip)."
	fi
	domain=${domain#https://}
	domain=${domain#http://}
	domain=${domain%%/*}
	if ! getent hosts "$domain" >/dev/null 2>&1; then
		echo "Warning: $domain does not resolve yet. HTTPS starts working once its DNS A record points here."
	fi

	# Building the images on a 1 GB VM needs swap; add 2 GB only when the machine has none.
	mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
	swap_kb=$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)
	if [ "$mem_kb" -lt 2000000 ] && [ "$swap_kb" -eq 0 ] && [ ! -e /swapfile ]; then
		echo "Adding a 2 GB swap file (this VM has under 2 GB of RAM and no swap)..."
		$sudo fallocate -l 2G /swapfile && $sudo chmod 600 /swapfile && $sudo mkswap /swapfile >/dev/null &&
			$sudo swapon /swapfile && echo '/swapfile none swap sw 0 0' | $sudo tee -a /etc/fstab >/dev/null
	fi

	if ! command -v docker >/dev/null 2>&1; then
		echo "Installing Docker..."
		curl -fsSL https://get.docker.com | $sudo sh
	fi
	# Veyl comes back after a reboot only if Docker starts at boot (the containers use restart: unless-stopped).
	if command -v systemctl >/dev/null 2>&1; then
		$sudo systemctl enable --now docker >/dev/null 2>&1 || echo "Warning: could not enable Docker at boot. Run: sudo systemctl enable docker"
	fi
	docker="docker"
	docker info >/dev/null 2>&1 || docker="$sudo docker"
	$docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is missing. Install the docker-compose-plugin package, then re-run."

	if [ -f .env ]; then
		echo "Keeping existing .env (deleting it would lose access to stored credentials)."
	else
		key="k$(date -u +%Y%m%d):$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
		umask 077
		sed -e "s|^VEYL_API_DOMAIN=.*|VEYL_API_DOMAIN=$domain|" \
			-e "s|^VEYL_MASTER_KEYS=.*|VEYL_MASTER_KEYS=$key|" \
			-e "s|^VEYL_APP_ORIGIN=.*|VEYL_APP_ORIGIN=https://$domain|" \
			-e "s|^VEYL_ALLOW_SIGNUP=.*|VEYL_ALLOW_SIGNUP=first|" .env.example >.env
		echo "Wrote .env with a new encryption key."
	fi

	# Rebuild only what changed since the last successful build; the first install builds both.
	# One image at a time keeps the build inside 1 GB of RAM plus swap.
	head=$(git rev-parse HEAD 2>/dev/null || echo none)
	for svc in engine web; do
		stamp=.git/veyl-built-$svc
		last=$(cat "$stamp" 2>/dev/null || true)
		if [ -z "$last" ] || [ "${last#* }" != "$domain" ] || [ -z "$($docker compose images -q "$svc" 2>/dev/null)" ] ||
			! git diff --quiet "${last%% *}" -- "$svc" 2>/dev/null; then
			echo "Building $svc (the first build takes a few minutes on a small VM)..."
			$docker compose build "$svc"
			[ ! -d .git ] || echo "$head $domain" >"$stamp"
		else
			echo "$svc: no changes, skipping build."
		fi
	done
	$docker compose up -d

	printf 'Waiting for https://%s ' "$domain"
	i=0
	until curl -fsS "https://$domain/healthz" >/dev/null 2>&1 && curl -fsS -o /dev/null "https://$domain/login" 2>/dev/null; do
		i=$((i + 1))
		if [ "$i" -gt 60 ]; then
			echo
			fail "Not reachable after 5 minutes. Check that $domain points to this machine, that ports 80 and 443 are open, and the logs: cd $(pwd) && $docker compose logs"
		fi
		printf .
		sleep 5
	done
	echo " ok"

	cat <<EOF

Veyl is live:  https://$domain/login

  1. Open that link and create your account. It becomes the owner; sign-up closes right after.
  2. Connect a Vercel project. Veyl starts read-only: nothing changes on your firewall until you allow it.
  3. Back up your encryption key to a password manager (never paste it in a chat or ticket).
     Without it, stored Vercel credentials cannot be decrypted. Show it with:
       grep VEYL_MASTER_KEYS $(pwd)/.env

To update later, run the same command again.
EOF
}

fail() {
	echo "Error: $*" >&2
	exit 1
}

main "$@"
