# Mycelium Kubernetes & Argo CD Deployment (`gateway-udp` + `UDPRoute`)

Deploys a zero-knowledge, WireGuard-style stealth HMAC-gated Mycelium Peer-STUN, Blinded Rendezvous, and `SocialRelayPacket` anchor behind its own **dedicated Cilium UDP Gateway (`gateway-udp`)** so UDP `42819` never shares a Gateway IP/listener with HTTP, HTTPS, gRPC, or TCP workloads.

## Defense-in-Depth Hardening

1. **WireGuard-Style Stealth Pre-Shared Relay Key (`MYCELIUM_RELAY_KEY`)**:
   - Every outer UDP packet must carry a valid constant-time `BLAKE3` keyed MAC + `±300s` anti-replay window under `MYCELIUM_RELAY_KEY` (`Secret/mycelium-relay-secrets`).
   - Any unauthenticated probe (`nmap -sU -p 42819`, Shodan, spoofed reflection attempts, malformed frames) is dropped on byte 0 with **zero reply bytes and zero state allocated** (`open|filtered` blackhole).
2. **Cilium eBPF Egress Lockdown (`CiliumNetworkPolicy`)**:
   - Blocks all egress to Kubernetes `cluster` endpoints, all TCP (except `kube-dns` `53/TCP`), and all private RFC1918 / CGNAT / link-local / management subnets (`10.0.0.0/8`, `11.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`, `fe80::/10`), allowing UDP egress strictly to public WAN peers (apply any site-local Wi-Fi VLAN exceptions in a cluster Kustomize overlay).
3. **Strictly Bounded Maps & Token-Bucket PPS Ceiling**:
   - Every table in `LiveMeshEngine` is strictly bounded and `Pong`/relay emission is rate-limited by `MAX_RELAY_PKTS_PER_SEC`.

## Topology

| Resource | Namespace | Address / Port | Purpose |
|---|---|---|---|
| `Gateway/gateway-udp` | `gateway` | `192.0.2.5` (`42819/UDP`, RFC 5737 example VIP) | Dedicated Cilium UDP-only Gateway isolated from HTTP/TCP Gateways |
| `UDPRoute/mycelium-relay` | `mycelium` | `gateway-udp` (`mycelium-udp`) -> `Service/mycelium-relay:42819` | L4 eBPF UDP forwarding to the relay pod |
| `Deployment/mycelium-relay` | `mycelium` | `[::]:42819/UDP`, `0.0.0.0:8080/TCP` (`/healthz`, `/readyz`) | Non-root (`10001`), read-only rootfs headless `mycelium relay` anchor backed by `4Gi` RWO PVC |

## Bootstrap & Secret Creation

```sh
KEY="$(openssl rand -base64 16 | tr '+/' '-_' | tr -d '=')"
kubectl create namespace mycelium --dry-run=client -o yaml | kubectl apply -f -
kubectl -n mycelium create secret generic mycelium-relay-secrets \
  --from-literal=MYCELIUM_RELAY_KEY="$KEY"
kubectl apply -k deploy/gateway
kubectl apply -k deploy/k8s
```

## Router & App Setup

1. Replace `192.0.2.5` in `deploy/gateway/gateway-udp.yaml` (or your GitOps overlay) with your cluster's dedicated UDP LoadBalancer VIP and forward external **`42819/UDP`** on your router to **`<udp-gateway-vip>:42819`** (UDP).
2. Read your relay key whenever needed via:
   ```sh
   kubectl -n mycelium get secret mycelium-relay-secrets -o jsonpath='{.data.MYCELIUM_RELAY_KEY}' | base64 -d; echo
   ```
3. Enter `<your-domain-or-wan-ip>#<MYCELIUM_RELAY_KEY>` once under **Settings -> Home Relay** in Mycelium — every QR code and invite link you share automatically passes both the host and key to invited friends.
