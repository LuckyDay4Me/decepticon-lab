# Decepticon Lab

Runbook for building an isolated, disposable lab that runs
[Decepticon](https://github.com/BitterSecurity/Decepticon), BitterSecurity's
open-source (Apache-2.0) autonomous red-team agent.

Maintained by **SGV Network Solutions** for authorized security testing.

> **Authorized use only.** Decepticon attacks whatever is placed in scope. Use it
> only against systems you own or have written authorization to test. Never scope
> a production system in this lab.

## Contents

| Document | Purpose |
|---|---|
| [Lab Build SOP](docs/lab-build-sop.md) | Build, isolate, validate, operate and tear down the lab |

## At a glance

- **Host:** Ubuntu 24.04 LTS VM, 16 GB RAM, 40 GB disk, Docker Engine and Compose v2
- **Network:** host-only lab segment for targets, plus a filtered uplink for the LLM provider
- **Release covered:** Decepticon `v2.2.2`
- **Telemetry:** off, and checked before every first launch

## Contributing

This repository holds reusable procedure only. Do not commit API keys, OAuth
tokens, `.env` files, client names, real IP addresses, Rules of Engagement,
findings or reports. Use placeholders such as `<TARGET_IP>`. Keep engagement
records in the client's approved evidence store.
