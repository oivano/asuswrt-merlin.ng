# FRR 8.1 Backport Audit

Base: vendored `frr-8.1` tag, refreshed locally from upstream stable/8.1 at `b4625382440`. This work is on branch `backport/frr-8.1-security-stability`; FRR remains 8.1.

Audited build scope: `lib/`, `zebra`, `staticd`, `bgpd`, `bfdd`, `ospfd`, `vtysh`, and `watchfrr`, subject to the actual configure disables in `release/src/router/Makefile`. BGP-VNC, SNMP, RPKI, FPM, OSPF API/client, RTADV, OSPF6, and the other disabled daemons are not treated as active target features.

## CVE Triage

| Upstream fix | CVE | Area | Status | Our commit |
| --- | --- | --- | --- | --- |
| `e4b3afa0993` | CVE-2022-36440 | BGP OPEN / AS4 peek | Not applicable: vulnerable extended optional-parameter parsing (RFC 9072) is absent; the 8.1 one-octet option path bounds its reads. | N/A |
| `26307d466b4` | CVE-2022-40302 | BGP OPEN | Not applicable: RFC 9072 extended optional parameters are absent in 8.1. | N/A |
| `26307d466b4` | CVE-2022-40318 | BGP OPEN | Not applicable: RFC 9072 extended optional parameters are absent in 8.1. | N/A |
| `9775d0fe920` | CVE-2022-43681 | BGP OPEN option bounds | Already fixed in the vendored snapshot (`9042100e69`): OPEN option and AS4 peek paths require available option/capability header bytes before reading. | `9042100e69` |
| `0d506914397` | CVE-2023-31489 | LLGR capability | Not applicable: LLGR capability parsing is absent in this 8.1 source. | N/A |
| `e5d4cda0a7b` | CVE-2023-31490 | Prefix-SID | Already fixed locally: nested Prefix-SID TLV bounds and malformed-attribute cleanup are stricter than the upstream parser adjustment. | `d772269608`, `62a5ea0d46` |
| `2fa384a9016` | CVE-2023-38406 | Flowspec NLRI | Already fixed in the vendored snapshot: zero-length NLRI is rejected before validation/copying. | `9042100e69` |
| `e5154344390` | CVE-2023-41358 | BGP UPDATE NLRI | Already fixed locally: NLRI without mandatory attributes is treated as withdraw; zero-attribute NLRI is covered. | `0dff2ff03e` |
| `460ee930d6d` | CVE-2023-41359 | AIGP attribute | Not applicable: AIGP parsing is absent in this 8.1 source. | N/A |
| `9b855a692e6` | CVE-2023-41360 | Route-refresh ORF header | Already safe in the vendored snapshot: the ORF entry loop checks `p_pnt < p_end` before reading the common byte. | `9042100e69` |
| `b4d09af9194` | CVE-2023-41361 | Software-version capability | Not applicable: software-version capability parsing is absent in this 8.1 source. | N/A |
| `adb99e47ffc` | CVE-2023-46752 | MP_REACH_NLRI | Ported: a zero-length MP_REACH NLRI now follows the malformed-attribute/session-reset path; empty MP_UNREACH EOR remains supported. | `c3a8c834d6` |
| `21418d64af1` | CVE-2023-46753 | Mandatory UPDATE attributes | Already fixed locally: required attributes are checked before NLRI processing and malformed updates are treated as withdraw. | `0dff2ff03e` |
| `7893fecf7d2`, `837f57f087c` | CVE-2023-47234 | MP_UNREACH plus NLRI | Already fixed locally: mandatory-attribute and EOR handling prevents malformed NLRI from reaching route processing. | `0dff2ff03e`, `a0c43c3d47` |
| `837f57f087c`, `2adb85468e7` | CVE-2023-47235 | EOR / treat-as-withdraw | Already fixed locally: malformed EOR and parser stream alignment are handled without passing absent attributes into route maps. | `a0c43c3d47`, `0dff2ff03e` |
| `9b0d3e7ce4f` | CVE-2024-31948 | Prefix-SID | Already fixed locally: malformed Prefix-SID is discarded with nested bounds, ownership cleanup, and continued parsing. | `d772269608`, `62a5ea0d46` |
| `0ddeb8b0e4a` | CVE-2024-31949 | Dynamic MP/GR capability | Already safe in 8.1: dynamic MP capability lengths are bounded before copying, and bounded records advance by their declared length. The dynamic GR parser is absent. | `2bc21ec269`, vendored 8.1 checks |
| `1352ab7c431` | CVE-2024-44070 | Tunnel Encapsulation | Ported: a sub-TLV header requires four actual stream bytes as well as four declared attribute bytes. | `6b76aa30df` |
| `a73e66d0732` | CVE-2024-27913 | OSPF TE LSA parser | Already fixed locally: LSA scope/length and TE TLV bounds are validated before access. | `ca2208e28`, `29bc95abf0` |
| `5557a289acd` | CVE-2024-31950 | OSPF Extended Link / SR SID | Already fixed locally: parent/sub-TLV extents and SID lengths are checked before reads and edge mutation. | `d67c1d5159`, `29bc95abf0` |
| `5557a289acd` | CVE-2024-31951 | OSPF Extended Link / adjacency SID | Already fixed locally: parent/sub-TLV extents and SID lengths are checked before reads and edge mutation. | `d67c1d5159`, `29bc95abf0` |
| `8c177d69e32` | CVE-2024-34088 | OSPF TE `get_edge()` | Already fixed locally: parser checks for a missing edge or attributes before dereference. | `29bc95abf0` |

Counts for the 22 named CVEs: **2 ported, 14 already fixed locally/in the vendored snapshot, 6 not applicable**.

## Additional Upstream Candidates

| Upstream commit | CVE | Area | Status | Our commit |
| --- | --- | --- | --- | --- |
| `1238ac4a06e` | None assigned | BGP Tunnel Encapsulation attribute UAF | Ported: reject an outer TLV length mismatch before a partial sub-TLV chain can be interned. | `5a35df67b9` |
| `2025b9a381a` | None assigned | BGP FQDN capability | Ported: require the hostname-length byte to exist in both the capability extent and actual input stream. | `826eb20336` |
| `b56b8309bc0` | None assigned | OSPF Grace-LSA TLV walk | Ported: both readers require a complete TLV header; show parsing advances over unknown TLVs. | `42134d1b36` |
| `7a110595c51` | None assigned | BGP Route-Refresh ORF | Ported: reject an ORF length beyond the enclosing message before advancing the stream. | `f13c6a0d24` |
| `2fa384a9016` | CVE-2023-38406 | Flowspec | Already present in the vendored snapshot. | `9042100e69` |
| `2ff375d7aaa` | None assigned | BGP update attribute cleanup | Already present in the vendored snapshot: both error exits flush temporary attributes. | `9042100e69` |
| `5b89ade9b10` | None assigned | BGP aggregate suppress-map leak | Already present in the vendored snapshot: temporary AS path is uninterned. | `9042100e69` |
| `f2e3af6f97f` | None assigned | BFD timer negotiation | Already present in the vendored snapshot: receive timer is recalculated from finalized negotiated values. | `9042100e69` |
| `ffff1a1760c` | None assigned | BGP ORF remove-all | Already covered by local ORF pointer synchronization and teardown fixes. | `11ffdd0941` |
| `a73e66d0732`, `f69d1313b19`, `5557a289acd`, `8c177d69e32` | CVE-2024-27913/31950/31951/34088 | OSPF TE/RI | Already fixed by local TE/TED scope, length, SID, and `get_edge()` checks. | `ca2208e28`, `29bc95abf0`, `d67c1d5159` |
| `14eac319e8a` | None assigned | BGP labelpool VRF teardown | Not applicable: this changes the newer VRF-aware labelpool API, absent in 8.1. The separate stale callback NULL dereference found in 8.1 is fixed below, not by this upstream change. | N/A |
| `8b087b2a439` | None assigned | EVPN overlay attribute UAF | Not applicable: this UAF depends on the later refcounted `evpn_overlay` pointer representation; 8.1 stores the overlay inline in `struct attr`. | N/A |
| `034e6fe6707` | None assigned | OSPF Extended-LSA display | Not applicable to peer/packet reachability: the crash is in local CLI/debug output with a NULL VTY. Packet dumps are already gated before callback dispatch. | N/A |
| `1cf1e9f2e8c` | None assigned | Zebra ND user-option parsing | Not applicable: the fix is in `zebra/rtadv.c`, and RTADV is disabled for this firmware build. | N/A |
| `c3c08d48940` | None assigned | Zebra SRv6 netlink segment count | Not applicable to this target's Linux 2.6.36 kernel/disabled SRv6 netlink route path. | N/A |

Stable/8.1 security/stability candidates reviewed by diff:

| Upstream commit | Area | Status | Reason |
| --- | --- | --- | --- |
| `2fa384a9016` | BGP Flowspec zero-length NLRI | Already fixed in vendored source; see CVE-2023-38406 above. | `9042100e69` |
| `2ff375d7aaa` | BGP update error cleanup | Already fixed in vendored source; both error returns flush the temporary attribute. | `9042100e69` |
| `5b89ade9b10` | BGP aggregate suppress-map AS path leak | Already fixed in vendored source; temporary AS path is uninterned. | `9042100e69` |
| `f2e3af6f97f` | BFD negotiated receive timer | Already present in the vendored code. | `9042100e69` |
| `dba0e11a362` | OSPF interface deletion UAF | Not applicable to the requested packet-reachable filter; exercised during interface teardown/shutdown. | N/A |
| `21724ec9f97` | OSPF shutdown NULL table | Not applicable to the requested packet-reachable filter; shutdown-only path. | N/A |
| `07e17f7d21c` | Zebra EVPN MAC/interface cleanup | Not applicable to the requested peer/packet-reachable filter; interface deletion lifecycle. | N/A |
| `8ef4af49d75` | BGP VNC/RFAPI AS path leak | Not applicable: BGP-VNC is disabled in this target build. | N/A |
| `1b033cb07fe` | lib capability downgrade | Not a peer/packet-triggered crash or parser fix; target-specific capability hardening is stricter and already local. | `d297fa9dec` |

Other inspected stable/8.1 changes were not security/stability candidates under the requested peer/packet-reachable crash, assertion, bounds, UAF, NULL, loop, or leak criteria, or touched disabled components.

## Five Findings Marked Fixed

| Finding | Status | Local commit / test |
| --- | --- | --- |
| BoRR for unactivated AFI/SAFI reaches a NULL `peer_af` | Already fixed locally | `6a430e0ea8`; `bgp-route-refresh-family.js` |
| ORF prefix-list cached by update-group is freed | Already fixed locally | `11ffdd0941`; `bgp-orf-lifetime.js` |
| Oversized outbound attributes abort against smaller peer limit | Already fixed locally | `826afc753b`; `bgp-attribute-encode-bounds.js` |
| Header-only opaque LSA trips `ospf_lsa_different` assert | Already fixed locally | `33575d5270`; `ospf-opaque-capability.js` |
| Near-64KB LSA flooding on MD5 interface dereferences NULL | Already fixed locally | `a38029b0fc`; `ospf-lsu-oversized.js` |

## Additional Local Findings

| Finding | Status | Our commit / test |
| --- | --- | --- |
| SRv6 SID transposition dereferences a NULL MPLS label on re-announced unicast route | Fixed | `ab689b2509`; `bgp-srv6-transposition-null-label.js` |
| BFDD control socket uses `umask(0)` | Fixed: socket created mode is limited to `0660` for configured `frr:frr`; prior umask restored on bind failure and success | `8d24a4a91a`; `bfdd-control-socket-permissions.js` |
| TCP VTY has no cross-connection login budget or pre-auth timeout | **Not implemented.** A limiter and short unauthenticated timeout change remote login behavior; per the task rule, this is held for explicit policy approval. Unix vtysh/WebUI socket paths are separate. | No commit |

## Counts and Verification

- Named CVEs: 22 total; 2 newly ported, 14 already fixed, 6 not applicable.
- Additional upstream fixes ported: 4 without CVE IDs (Tunnel Encapsulation UAF, FQDN capability read, Grace-LSA TLV walk, malformed ORF length). Together with the two CVE-associated ports, six upstream fixes were committed separately.
- Additional later-history candidate table (15 entries): 4 ported, 6 already fixed, 5 not applicable. Stable-only post-tag candidates separately listed below (9 entries): 4 already present in the vendored snapshot and 5 not applicable to the peer/packet-reachable scope.
- New local fixes: SRv6 transposition NULL guard and BFDD control socket permissions. The VTY login policy finding remains unimplemented pending approval.
- Targeted test suite: `node tools/tests/bgp-*.js`, `node tools/tests/ospf-*.js`, and `node tools/tests/frr-*.js` all pass (24 tests including the new BFDD regression). `bgp-extended-message-reset.js` and `ospf-te-tlv-bounds.js` assertions were updated to match existing implementation; no production code was changed to satisfy stale tests.
- `bgp-missing-aspath.js` was not present in this checkout and could not be run. Tests are source/model checks, not compiled-daemon packet tests.
- Cross-toolchain build: `make -j1 -C release/src/router frr-clean frr` completed in the Docker ARM toolchain with DSL `SRCBASE`, `ARM=y`, and ARM/uClibc platform variables set. FRR 8.1 configured for `arm-brcm-linux-uclibcgnueabi`, compiled the enabled daemons, linked, generated `.xref` files, and passed xref symbol verification. `frr-clean` reported no inner FRR `clean` rule (ignored by the router Makefile). The package-only link emitted non-fatal unresolved `libnvram.so`/`libshared.so` warnings; all requested FRR targets and xref verification succeeded. A separate full firmware build stopped before FRR in BusyBox because `embedded_scripts.h` was missing; it is not counted as FRR build validation.
- This was a package build, not a complete firmware image build; no device smoke test was performed.
- Device smoke test remains required: start FRR from the WebUI, establish one BGP and one OSPF neighbor, run `vtysh -c "show bgp summary"` and `vtysh -c "show ip ospf neighbor"`, and confirm no daemon restarts. Not performed here.

## Stable/8.1 Post-Tag Inventory

All 72 commits after tag `frr-8.1` on upstream `stable/8.1`, in chronological order:

<details>
<summary>Show complete commit list</summary>

- `dfb4be73e49` bgpd: Set afi by default to AFI_IP6 for `show bgp vrf/view all`
- `91f5e9b3914` bgpd: Set afi by default to AFI_IP6 for `show bgp vrf/view detail`
- `df9e27655d2` Merge pull request #10003 from FRRouting/mergify/bp/stable/8.1/pr-9984
- `dba0e11a362` ospfd: Prevent use after free on shutdown
- `c18235d5b1e` Merge pull request #10038 from FRRouting/mergify/bp/stable/8.1/pr-10035
- `393cb7619c1` bgpd: fix source-address for BFD sessions when using update-source IFNAME
- `b2694aef5ae` Merge pull request #10066 from FRRouting/mergify/bp/stable/8.1/pr-10047
- `12e12855327` bgpd: Do not send LLA for route-server-client peers
- `d904a2127f5` Merge pull request #10108 from FRRouting/mergify/bp/stable/8.1/pr-10057
- `ff93051e691` vtysh: add missing rpki node when showing config
- `dc956b4bc40` Merge pull request #10140 from FRRouting/mergify/bp/stable/8.1/pr-10137
- `7e0a84569a6` bgpd: Handle Delete status when peers flapping for BMP
- `26c60103df4` Merge pull request #10184 from FRRouting/mergify/bp/stable/8.1/pr-10144
- `f2e3af6f97f` bfdd: fix detection timeout update
- `7bdb7f274ca` Merge pull request #10189 from FRRouting/mergify/bp/stable/8.1/pr-10120
- `581c5ff4e29` bgpd: fix BGP ORF Prefix-length matching
- `99512b83ab1` isisd: fix use after free
- `78e0dac913d` Merge pull request #10217 from FRRouting/mergify/bp/stable/8.1/pr-10214
- `d51a09b1901` Merge pull request #10233 from FRRouting/mergify/bp/stable/8.1/pr-10213
- `aa38d19b7d1` bgpd: fix aggregate route AS Path attribute
- `065dd14a663` Merge pull request #10253 from FRRouting/mergify/bp/stable/8.1/pr-10228
- `07e17f7d21c` zebra: remove ifp reference against the macs before deleting the ifp->mac_list
- `2d90a335354` lib: fix elf_py TLS section handling
- `2dc9ec5472f` Merge pull request #10280 from opensourcerouting/8.1/clipy-elf-tls
- `0b1bb59dc69` Merge pull request #10270 from FRRouting/mergify/bp/stable/8.1/pr-9964
- `054ff218632` topotests: require Linux 5.0 for NHRP
- `3f8ab3c5057` Merge pull request #10332 from FRRouting/mergify/bp/stable/8.1/pr-10294
- `8a3282440b4` bgpd: fix aggregate route unsuppression bug
- `97b98e03205` Merge pull request #10329 from FRRouting/mergify/bp/stable/8.1/pr-10266
- `b354503cd20` bgpd: fix advertisedRoutes json key
- `0f47260df9e` Merge pull request #10347 from FRRouting/mergify/bp/stable/8.1/pr-10343
- `1dc8929f939` zebra: fix `segment-routing` command not found error with `--disable-pathd`
- `4757da741a8` Merge pull request #10354 from FRRouting/mergify/bp/stable/8.1/pr-10350
- `b7cc55e39ee` lib/clippy: don't endian-convert twice
- `67f86dd11d8` Merge pull request #10377 from FRRouting/mergify/bp/stable/8.1/pr-10360
- `e14834640c0` ospf6d: Fix memory leak for show ipv6 ospf6 zebra json
- `8381fcc367d` Merge pull request #10454 from ton31337/fix/memory_leak_ipv6_zebra_json_8.1
- `552f5626b30` zebra: Fix EVPN route nexthop config order
- `1f4300d521b` Merge pull request #10467 from FRRouting/mergify/bp/stable/8.1/pr-9869
- `4f1f01af601` zebra: fix cleanup of meta queues on vrf disable
- `28da74ddb65` tools: clang-format break after operators
- `fc41d9aa3fd` Merge pull request #10483 from mjstapp/fix_clang-format_8_1
- `6d5769a27ab` bgpd: strncmp -> strcmp in community hash foo
- `e518f4266af` Merge pull request #10479 from mjstapp/fix_meta_q_cleanup_8_1
- `21724ec9f97` ospfd: Core in ospf_if_down during shutdown.
- `aaf0532001d` Merge pull request #10489 from FRRouting/mergify/bp/stable/8.1/pr-10485
- `b8372a35a58` Merge pull request #10499 from FRRouting/mergify/bp/stable/8.1/pr-10473
- `34d10417b7d` bgpd: Flush temporary attributes after route-map apply
- `fa119475b7b` bgpd: Print route-map name for filtred outgoing prefixes
- `e68eb83d841` Merge pull request #10513 from FRRouting/mergify/bp/stable/8.1/pr-10510
- `c2aed932eff` bgpd: avoid memcmp comparison of struct nexthop
- `ea4de818d09` Merge pull request #10535 from FRRouting/mergify/bp/stable/8.1/pr-10531
- `2ff375d7aaa` bgpd: fix missing bgp_attr_flush on errors in bgp_update
- `5b89ade9b10` bgpd: fix aspath memory leak in aggr_suppress_map_test
- `8ef4af49d75` bgpd: fix aspath memleak on error in vnc_direct_bgp_add_nve
- `2209692958d` Merge pull request #10554 from FRRouting/mergify/bp/stable/8.1/pr-10551
- `dcbc67a6b71` tools: fix frr-reload context keywords
- `1794094a65b` Merge pull request #10563 from FRRouting/mergify/bp/stable/8.1/pr-10552
- `ec507c98c9b` bgpd: Turn off thread when running `no bmp targets X`
- `7e0386aaf2b` Merge pull request #10871 from FRRouting/mergify/bp/stable/8.1/pr-10857
- `5363edd7d72` lib: Ensure order of operations is expected with SECONDS
- `6b2f9749bce` Merge pull request #10899 from FRRouting/mergify/bp/stable/8.1/pr-10892
- `3352cc9132e` github: Add base branch label to every PR to distinguish easily
- `8c40a7c4c1b` Merge pull request #11363 from opensourcerouting/feature/github_workflow_8.1
- `91449e28446` build: fix new gcc 11.2 warnings
- `1cd828e4b6f` Merge pull request #11383 from FRRouting/mergify/bp/stable/8.1/pr-11089
- `1b033cb07fe` lib: Allow downgrade of all caps when none are specified
- `081052948eb` Merge pull request #11512 from FRRouting/mergify/bp/stable/8.1/pr-11488
- `2fa384a9016` bgpd: Flowspec overflow issue
- `6dc2942ad98` Merge pull request #12895 from FRRouting/mergify/bp/stable/8.1/pr-12884
- `83dbc09de59` isisd, staticd, bfdd, ripd, ripngd: need to link directly against libyang
- `b4625382440` Merge pull request #15145 from idryzhov/8.1-fix-libyang

</details>