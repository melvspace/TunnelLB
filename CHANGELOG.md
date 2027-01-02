# Changelog

## [0.4.1](https://github.com/melvspace/TunnelLB/compare/v0.4.0...v0.4.1) (2027-01-02)


### Bug Fixes

* **chart:** sync chart versions and unify releases ([7b45a34](https://github.com/melvspace/TunnelLB/commit/7b45a34fd43c21fbf0e62b64bf45a6c81cd9b510))

## [0.4.0](https://github.com/melvspace/TunnelLB/compare/v0.3.0...v0.4.0) (2027-01-01)


### Features

* **metrics:** expose TunnelLB and FRP telemetry [#4](https://github.com/melvspace/TunnelLB/issues/4) ([#9](https://github.com/melvspace/TunnelLB/issues/9)) ([9232acf](https://github.com/melvspace/TunnelLB/commit/9232acf95b23fe2b11fabc424e31c4d9a3fc89e8))


### Bug Fixes

* **allocation:** preserve granted ports across policy changes ([5d950f1](https://github.com/melvspace/TunnelLB/commit/5d950f112aa7ca0e0717abb7cbb76e5386797798))
* **connector:** tolerate malformed FRP output without dropping sessions ([93b1d8d](https://github.com/melvspace/TunnelLB/commit/93b1d8df047383bd3d4d48bfb73e8419f93b67e5))
* **controller:** attempt connector revocation on every replica ([24c7ce5](https://github.com/melvspace/TunnelLB/commit/24c7ce51e26a42cec8fd495f82cbb03c1b4aaadf))
* **controller:** continue reconciling replicas after local API failures ([936e484](https://github.com/melvspace/TunnelLB/commit/936e4845cfdf612e51a6311f72a8041e21e8ed83))
* **controller:** enforce pinned SSH identity through cleanup and enrollment ([68763db](https://github.com/melvspace/TunnelLB/commit/68763db96fb8a9dd95c72e26ed453f6b91fea1f6))
* **controller:** filter unmanaged events and collect orphaned port leases ([ae028fc](https://github.com/melvspace/TunnelLB/commit/ae028fc8e5cd74c9c723e57ec1658eb45093d99b))
* **controller:** propagate connector read errors and skip redundant state saves ([72100a7](https://github.com/melvspace/TunnelLB/commit/72100a78ac9a633276111ec9c47adb539162d254))
* **controller:** recheck stale endpoint identities once before revocation ([9b1e710](https://github.com/melvspace/TunnelLB/commit/9b1e7109bc76144e74a39275c37f9f80b76c5384))
* **controller:** reconcile replicas independently while preserving approved tunnels ([912a6ff](https://github.com/melvspace/TunnelLB/commit/912a6ffc97edb162135edde03bcba8c460ba448f))
* **controller:** reconcile Service status and finalizers without repeated patches ([e7b1a6f](https://github.com/melvspace/TunnelLB/commit/e7b1a6fd86c4cfee1bea09e3706bf2c88b6e7b03))
* **controller:** retry new automatic placements on other eligible edges ([d159ae2](https://github.com/melvspace/TunnelLB/commit/d159ae297500a604be4ee014ce11f8cfb23664a6))
* **controller:** revoke lost credentials before renewal on the same edge ([ee1bbea](https://github.com/melvspace/TunnelLB/commit/ee1bbeac02cc9cfd9837b8b9f164b8fb174cef9e))
* **controller:** surface failed revocations during backend outages ([9c49283](https://github.com/melvspace/TunnelLB/commit/9c492834c177c3f724df79cc4b96ff9c0e066d12))
* **controller:** verify alternate capacity before releasing a reservation ([42c6126](https://github.com/melvspace/TunnelLB/commit/42c612639c980181a159d42b05d623518c1687c8))
* **firewall:** verify UFW rule ownership before deletion ([91d2239](https://github.com/melvspace/TunnelLB/commit/91d223978da091dcededbd389b137a36e7f219fe))
* **http:** isolate health probes and scrapes from connection failures ([ef4e4c7](https://github.com/melvspace/TunnelLB/commit/ef4e4c7daf9b77345c271c29d702ffcfa2911497))
* **jobs:** avoid retrying reservations selected for fallback ([4107a15](https://github.com/melvspace/TunnelLB/commit/4107a1556e6fc53f65b7205a0b664fcedac08e22))
* **jobs:** consume completed operations before scheduling more work ([9e09deb](https://github.com/melvspace/TunnelLB/commit/9e09debe0045c7598963066dacd92596ced168e9))
* **jobs:** persist SSH retry backoff and stagger successful checks ([d76679e](https://github.com/melvspace/TunnelLB/commit/d76679e2b915d70068f0072b9454703510e46626))
* **metrics:** bind standalone connectors to loopback by default ([307fc4e](https://github.com/melvspace/TunnelLB/commit/307fc4e60651f7c251ad34b4b3566a604f17c83c))
* **metrics:** report current connector restarts and nonnegative SSH durations ([a6b3da3](https://github.com/melvspace/TunnelLB/commit/a6b3da357438bc8eef8e761fe3e46919efac68a7))
* **metrics:** restrict scrapes to enabled controller and connector listeners ([3d76fd9](https://github.com/melvspace/TunnelLB/commit/3d76fd913d08e1d8464f3ec940d1f6145a7d4338))
* **provision:** recover interrupted systemd template upgrades ([0ebe690](https://github.com/melvspace/TunnelLB/commit/0ebe690d7893771b17ec32afbda23b17ae15e67d))
* **provision:** reject replayed monitoring ports that overlap SSH ([fbc901b](https://github.com/melvspace/TunnelLB/commit/fbc901b56ca77c9b4363ea22c80f0e84fb24fbf7))
* **provision:** verify IPv6 loopback and the enrolled systemd template ([6588ce2](https://github.com/melvspace/TunnelLB/commit/6588ce245a32d685b4524f5f534922e48d6d4c41))
* **resources:** reconcile Kubernetes defaults without redundant patches ([37ebf1d](https://github.com/melvspace/TunnelLB/commit/37ebf1dbc2afcfe0949824e6799c91c1d9b62515))
* **store:** reject stale publication state transitions ([32347f5](https://github.com/melvspace/TunnelLB/commit/32347f52832078e106ac5298ad8d02ecffe4dba7))
* **validation:** enforce consistent port pairs and workload limits ([2b94f54](https://github.com/melvspace/TunnelLB/commit/2b94f54a4947f5f8d9fbb2584ef9cbc46ad62ae5))
* **workers:** schedule supported nodes and refresh immutable SSH jobs ([991e9d4](https://github.com/melvspace/TunnelLB/commit/991e9d40b95b97c815c44df7e06060ba01066b42))

## [0.3.0](https://github.com/melvspace/TunnelLB/compare/v0.2.1...v0.3.0) (2026-11-02)


### Features

* support Server label selectors for regional allocation ([#7](https://github.com/melvspace/TunnelLB/issues/7)) ([118b639](https://github.com/melvspace/TunnelLB/commit/118b639b67874d2443c25429ba0b765b26b11ca9))

## [0.2.1](https://github.com/melvspace/TunnelLB/compare/v0.2.0...v0.2.1) (2026-11-02)


### Bug Fixes

* **controller:** reconcile remote rules for healthy publications ([eaef9b6](https://github.com/melvspace/TunnelLB/commit/eaef9b666590ffecd5fd9fe7baefb1c3ad736bdb))
* **provision:** allow hosts with k3s or Tailscale ([41e4e58](https://github.com/melvspace/TunnelLB/commit/41e4e5820674094c373f542350f7704af4aa5876))
* **provision:** preserve actionable worker diagnostics ([39d254e](https://github.com/melvspace/TunnelLB/commit/39d254e6a1d73444594c44e356a7ad6923118cb0))

## [0.2.0](https://github.com/melvspace/TunnelLB/compare/v0.1.0...v0.2.0) (2026-10-20)


### Features

* **firewall:** manage publication UFW rules and diagnostics ([55cc3fa](https://github.com/melvspace/TunnelLB/commit/55cc3fa134695fc8c88447b6d42a3abf94e0f5aa))

## 0.1.0 (2026-10-20)


### Features

* add TunnelLB Kubernetes load balancer ([f32dd48](https://github.com/melvspace/TunnelLB/commit/f32dd481266ba694c6d68407deae2f6ce715010c))
* **host:** reserve ports across cluster registrations ([c30054d](https://github.com/melvspace/TunnelLB/commit/c30054d432792479c32fd42a149eaa77762d722a))


### Bug Fixes

* accept default load balancer NodePorts ([f70f380](https://github.com/melvspace/TunnelLB/commit/f70f38028ab2abd50dfda0b512be612093530462))
