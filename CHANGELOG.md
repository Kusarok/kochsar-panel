# Changelog

## 0.2.3

Improve configuration compatibility with Xray-core 26.11.9 while preserving the
router's saved settings, firewall rules and DNS configuration.

### Fixed

- Generate Hysteria2 port hopping as a `udphop` UDP mask instead of the obsolete
  `quicParams.udpHop` field, which newer cores silently ignore. Preserve both
  local-socket and remote-port rotation, with Salamander applied in the correct
  order.
- Emit TLS certificate pins (`pcs` / Hysteria2 `pinSHA256`) and certificate names
  (`vcn`) as comma-separated strings. The previous array representation was a
  preexisting defect that prevented these configurations from loading.
- Move the direct outbound's DNS strategy to `sockopt.domainStrategy`, preserving
  its transparent-proxy bypass mark and avoiding the deprecated Freedom field.
- Reject public VLESS servers without TLS, REALITY or VLESS Encryption, and
  public Trojan servers without TLS or REALITY, during link import. Preserve the
  core's private-host exemptions without performing DNS lookups.

### Added

- Show the Xray core version separately from the application version in the
  English and Persian panels. Cache version queries and bound subprocess time
  and output, including transient executable-write-lock handling.
- Show bounded compatibility notices from successful core validation. Notices
  use predefined summaries rather than exposing configuration values or raw
  core diagnostics. Existing Shadowsocks support remains available.
- Add a dependency lockfile and expand compatibility regression coverage for
  main configurations and multi-node latency-probe configurations.

### Validation

- Passed 228 unit tests; ran both ignored configuration exporters separately.
- Validated all 16 generated configurations with Xray-core 26.11.9 on ARMv7,
  including Hysteria2 hopping, TLS pins, certificate names and a mixed-protocol
  latency-probe configuration.
- Passed panel JavaScript syntax checks and live OpenWrt checks for the panel,
  SOCKS and transparent traffic, DNS, service startup configuration and process
  stability. Saved settings and the system firewall matched the pre-deployment
  snapshots; application firewall rules and policy routing also matched.
