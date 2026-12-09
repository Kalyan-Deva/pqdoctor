# Consistency across a name's addresses, IPv4 and IPv6 (build order #13)

    sudo -v; bash lab/consistency/consistency-lab.sh ~/pqdoctor-target/debug/pqdoctor

Two network namespaces joined by a veth (IPv4 10.79.0.0/24, IPv6 fd79::/64, `nodad`, default
routes so pqdoctor sees an IPv6 route), one nginx answering on five addresses: 10.79.0.2,
10.79.0.3 and fd79::2 post-quantum (X25519MLKEM768:X25519), 10.79.0.4 and fd79::3 classical. `ip
netns exec` bind-mounts `/etc/netns/<ns>/hosts`, which gives each test name its mix:

| name | addresses | expected finding |
|---|---|---|
| same.test | 10.79.0.2 10.79.0.3 fd79::2 | same |
| split.test | 10.79.0.2 10.79.0.3 fd79::3 | family-split (IPv6 differs) |
| within.test | 10.79.0.2 10.79.0.4 fd79::2 | within-family (10.79.0.4 differs) |
| away.test | 10.79.0.2 fd79::9 | one-answered (nothing on fd79::9) |

2026-12-08: 4/4. Needs passwordless sudo, nginx, openssl, jq. Pass the freshly built binary: the
installed `pqdoctor` may be older than the `consistency` field. Not checked live over IPv6:
neither test machine has an IPv6 route.
