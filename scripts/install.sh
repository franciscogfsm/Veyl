#!/bin/sh
# One-command install (and update) of the Veyl API on a Linux VM: Docker + Caddy, automatic HTTPS.
#
#   curl -fsSL https://raw.githubusercontent.com/franciscogfsm/Veyl/main/scripts/install.sh | sh -s -- api.example.com https://veyl-you.vercel.app
#   ./scripts/install.sh api.example.com https://veyl-you.vercel.app     # from a checkout
#
# Point the DNS A record at this machine and open ports 80/443 first. Safe to re-run: an
# existing .env is kept, so the encryption key never changes under a live database.
# Everything runs inside main(), so a download cut short by the network executes nothing.
set -eu

main() {
	domain=${1:-}
	app=${2:-}
	if [ -z "$domain" ]; then printf 'API domain (DNS A record pointing here, e.g. api.example.com): '; read -r domain </dev/tty; fi
	if [ -z "$app" ]; then printf 'Dashboard URL (e.g. https://veyl-yourname.vercel.app): '; read -r app </dev/tty; fi
	domain=${domain#https://}
	domain=${domain#http://}
	domain=${domain%%/*}
	app=${app%/}
	case "$app" in https://* | http://localhost*) ;; *) fail "Dashboard URL must start with https://" ;; esac
	[ -n "$domain" ] || fail "API domain is required"

	sudo=""
	[ "$(id -u)" = 0 ] || sudo="sudo"

	# Inside a checkout: use it as is. Piped from curl: clone to ~/veyl, or update that clone.
	here=$(cd "$(dirname "$0")/.." 2>/dev/null && pwd || true)
	if [ -f "$here/docker-compose.yml" ] && [ -f "$here/scripts/install.sh" ]; then
		cd "$here"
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

	if ! getent hosts "$domain" >/dev/null 2>&1; then
		echo "Warning: $domain does not resolve yet. HTTPS starts working once its DNS A record points here."
	fi

	# Building the image on a 1 GB VM needs swap; add 2 GB only when the machine has none.
	mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
	swap_kb=$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)
	if [ "$mem_kb" -lt 2000000 ] && [ "$swap_kb" -eq 0 ] && [ ! -e /swapfile ]; then
		echo "Adding a 2 GB swap file (this VM has under 2 GB of RAM and no swap)..."
		$sudo fallocate -l 2G /swapfile && $sudo chmod 600 /swapfile && $sudo mkswap /swapfile >/dev/null && $sudo swapon /swapfile 			&& echo '/swapfile none swap sw 0 0' | $sudo tee -a /etc/fstab >/dev/null
	fi

	if ! command -v docker >/dev/null 2>&1; then
		echo "Installing Docker..."
		curl -fsSL https://get.docker.com | $sudo sh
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
			-e "s|^VEYL_APP_ORIGIN=.*|VEYL_APP_ORIGIN=$app|" \
			-e "s|^VEYL_ALLOW_SIGNUP=.*|VEYL_ALLOW_SIGNUP=first|" .env.example >.env
		echo "Wrote .env with a new encryption key."
	fi

	$docker compose up -d --build

	printf 'Waiting for https://%s/healthz ' "$domain"
	i=0
	until curl -fsS "https://$domain/healthz" >/dev/null 2>&1; do
		i=$((i + 1))
		if [ "$i" -gt 60 ]; then
			echo
			fail "Not reachable after 5 minutes. Check that the DNS A record for $domain points here, that ports 80 and 443 are open, and the logs: $docker compose logs caddy engine"
		fi
		printf .
		sleep 5
	done
	echo " ok"

	cat <<EOF

Veyl API is live at https://$domain   (installed in $(pwd))

Next:
  1. Deploy the dashboard on Vercel (root directory: web) with
       NEXT_PUBLIC_VEYL_API_URL=https://$domain
  2. Open $app/login and create your account. Sign-up closes by itself after the first account.
  3. Connect a project. Veyl starts read-only: nothing changes on your firewall until you allow it.
  4. Back up this line somewhere safe. Without it, stored Vercel credentials cannot be decrypted:
       $(grep '^VEYL_MASTER_KEYS=' .env)

To update later: cd $(pwd) && git pull && ./scripts/install.sh $domain $app
EOF
}

fail() {
	echo "Error: $*" >&2
	exit 1
}

main "$@"
