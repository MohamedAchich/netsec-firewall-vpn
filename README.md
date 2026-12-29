# netsec-firewall-vpn

Network-as-code for a two-site company network: one `inventory.yaml` generates the **nftables firewall** and the
**WireGuard site-to-site VPN** configuration of every edge router.

- Default-deny input and forward chains, stateful rules (`ct state`), invalid-packet drop, rate-limited ICMP and logging
- Admin SSH only from allowed subnets, rate limited; DNS / DHCP only from the LAN
- **NAT**: masquerade to the internet and **port forwarding** (DNAT) to internal servers, with matching forward rules
- **WireGuard** peers with endpoints, AllowedIPs (peer VPN IP + remote LAN) and keepalive
- Validation before rendering: VPN addresses inside the VPN subnet, no overlapping LANs, forward targets inside the LAN
- Tests check the generated rules and **syntax-check them with `nft -c`** in a container; GitHub Actions CI

```bash
python -m netsec.render inventory.yaml out/
sudo nft -f out/warehouse.nft && sudo wg-quick up ./out/warehouse-wg0.conf
```
