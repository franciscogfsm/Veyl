# Deploying the Veyl engine on Oracle Cloud Always Free

Oracle's Always Free tier includes Ampere A1 (ARM64) compute. Capacity varies by region and is sometimes unavailable. This guide also works unchanged on any small Linux VPS (Hetzner, DigitalOcean, Scaleway: 1 vCPU / 1 GB is enough to start).

> Free infrastructure is fine for evaluation and small deployments. It is not a production capacity guarantee. The benchmark suite (`docs/benchmarks/RESULTS.md`) reports simulated engine cost per project so you can size your own instance.

## 1. Create the instance

1. **Compute → Instances → Create instance.**
2. Image: **Ubuntu 24.04** (aarch64). Shape: **VM.Standard.A1.Flex**. 1 OCPU / 6 GB is plenty.
3. Add your SSH public key. Create.
4. **Networking → VCN → Security List**: allow ingress TCP 80 and 443 from `0.0.0.0/0`. Do **not** open 8080 or 3000. Caddy fronts both.
5. Ubuntu images on OCI also ship host firewall rules:
   ```bash
   sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 80 -j ACCEPT
   sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 443 -j ACCEPT
   sudo netfilter-persistent save
   ```

## 2. Install Docker

```bash
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER && newgrp docker
```

## 3. Configure

```bash
git clone https://github.com/franciscogfsm/Veyl && cd Veyl
cp .env.example .env
docker compose build engine
echo "$(docker compose run --rm engine keygen)" >> .env      # VEYL_MASTER_KEYS=...
echo "VEYL_ADMIN_TOKEN=$(openssl rand -hex 32)" >> .env
```

Edit `.env`:

- `VEYL_DOMAIN=veyl.example.com`, `VEYL_API_DOMAIN=api.veyl.example.com` (DNS A records → instance IP)
- `VEYL_APP_ORIGIN=https://veyl.example.com`
- `NEXT_PUBLIC_VEYL_API_URL=https://api.veyl.example.com`
- Optional Supabase: `VEYL_STORE=supabase`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`. Apply `supabase/migrations/*.sql` first.

**Back up `VEYL_MASTER_KEYS`.** Without it, stored credentials cannot be decrypted and every connection must be re-authorized.

## 4. Run

```bash
docker compose --profile tls up -d
docker compose ps        # engine should be healthy
```

Open `https://veyl.example.com/login` and use **Self-hosted engine token** with your `VEYL_ADMIN_TOKEN`.

## Rotating the encryption key

Prepend a new key: `VEYL_MASTER_KEYS=k2026b:<new>,k2026a:<old>`, then restart. At startup the engine re-encrypts every credential with the first key. Remove the old key after one successful restart.

## Dashboard on Vercel instead

The dashboard can be deployed to Vercel (root directory `web/`) while the engine stays on this VM. Set the same `NEXT_PUBLIC_*` variables in the Vercel project and point `VEYL_APP_ORIGIN` at the Vercel URL.

## Updating

```bash
git pull && docker compose --profile tls up -d --build
```

The engine is stateless apart from the store. With `VEYL_STORE=memory`, a restart loses incidents and connections. Use Supabase for anything beyond evaluation.
