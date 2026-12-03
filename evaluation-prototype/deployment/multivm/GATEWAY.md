# Gateway configuration used by the distributed evaluation

The evaluated Gateway VM routed three isolated `/24` networks and retained a
separate management interface:

| Interface | Address | Connected domain |
| --- | --- | --- |
| `enp2s0` | `172.16.201.40/24` | VM management network |
| `enp3s0` | `10.10.10.254/24` | Plant network |
| `enp11s0` | `10.10.20.254/24` | Vendor network |
| `enp26s0` | `10.10.30.254/24` | Security network |

IPv4 forwarding was enabled. The Plant, Vendor, and Security VMs used
`10.10.10.254`, `10.10.20.254`, and `10.10.30.254`, respectively, as the router
for inter-domain traffic. Interface names may differ on another hypervisor and
must be checked with `ip -brief address` before applying this configuration.

The firewall allowed the Vendor VM to reach Factory A on TCP port 8001, OPA on
TCP port 8181, and the accountability service on TCP port 9000. DDS-specific
UDP forwarding rules for ports 7400--7609 were also present in the underlying
VM template but are not required by the HTTP-based CoDA experiment.

Apply a tested network profile to all three domain-facing interfaces:

```bash
./apply_gateway_profile.sh clean
./apply_gateway_profile.sh 5ms
./apply_gateway_profile.sh 15ms
./apply_gateway_profile.sh 40ms
./apply_gateway_profile.sh 80ms
```

Reset all profiles with:

```bash
./reset_gateway_profile.sh
```

The delay value is applied on egress from each domain-facing Gateway interface.
The 15, 40, and 80 ms profiles also apply packet-loss rates of 0.1%, 0.5%, and
1%, respectively, as implemented in `apply_netem.sh`.
