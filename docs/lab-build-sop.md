# SOP: Decepticon Lab Build

| | |
|---|---|
| **Owner** | SGV Network Solutions |
| **Version** | 1.0 (draft for review) |
| **Applies to** | Decepticon `v2.2.2` on Ubuntu 24.04 LTS |
| **Review** | On every Decepticon upgrade, and at least every 6 months |

## 1. Purpose and scope

This SOP builds an isolated virtual lab for authorized security testing with
Decepticon, an LLM-driven agent that plans and runs real attack chains.

**In scope:** deliberately vulnerable or purpose-built targets on the lab segment.

**Out of scope, always:** production systems, client production networks,
employer networks, and anything without written authorization from its owner.
A client engagement outside this lab needs its own signed Rules of Engagement
(RoE) and its own network design.

### Placeholders

Replace these locally. Do not commit the real values.

| Placeholder | Meaning |
|---|---|
| `<UPLINK_IF>` | VM interface with filtered internet access |
| `<LAB_IF>` | VM interface on the host-only lab segment |
| `<LAB_CIDR>` | Lab segment, for example a dedicated `/24` |
| `<DNS_IP>` | DNS resolver the VM uses |
| `<TARGET_IP>` | Vulnerable target on the lab segment |

## 2. Architecture

```text
             Internet (LLM provider, HTTPS only)
                          |
                 [ filtered uplink ]
                          |
  +-----------------------+------------------------+
  | Decepticon VM (Ubuntu 24.04, Docker)           |
  |                                                |
  |  decepticon-net  (management plane)            |
  |    LiteLLM, PostgreSQL, Skillogy               |
  |    LangGraph and Neo4j join both networks      |
  |  sandbox-net     (sandbox / target plane)      |
  |    Kali sandbox, Sliver C2 (on demand)         |
  +-----------------------+------------------------+
                          |
            [ host-only lab segment ]
                          |
              Vulnerable target VM(s)
```

Offensive tools run in Decepticon's Kali container, so the host stays a minimal
Docker host. Do not install attack tools on it.

**The two Docker networks are not an isolation boundary.** Both are ordinary
bridge networks with outbound access, and LangGraph and Neo4j sit on both.
Isolation comes from the hypervisor network and the egress filter in
[section 5](#5-network-isolation).

## 3. Host VM specification

| Resource | Lab standard | Upstream minimum |
|---|---|---|
| OS | Ubuntu 24.04 LTS Server, minimal | Linux, macOS or WSL2 |
| RAM | 16 GB | 8 GB |
| Disk | 40 GB | 10 GB free |
| Network | 2 NICs: uplink and host-only | Outbound HTTPS |

- Use a dedicated VM on a machine that is not a managed corporate endpoint.
- Turn off shared folders, clipboard sharing and drag-and-drop with the host.
- Keep credentials, VPN profiles and client data off the VM.

## 4. Docker prerequisites

Docker Engine 24 or later with Compose v2 or later is required. This procedure
was run on Docker 29.10.2 and Compose 5.8.1.

1. Install Docker from Docker's own repository
   ([current instructions](https://docs.docker.com/engine/install/ubuntu/)):

   ```bash
   sudo apt update
   sudo apt install -y ca-certificates curl
   sudo install -m 0755 -d /etc/apt/keyrings
   sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
     -o /etc/apt/keyrings/docker.asc
   sudo chmod a+r /etc/apt/keyrings/docker.asc

   sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<EOF
   Types: deb
   URIs: https://download.docker.com/linux/ubuntu
   Suites: $(. /etc/os-release && echo "$VERSION_CODENAME")
   Components: stable
   Architectures: $(dpkg --print-architecture)
   Signed-By: /etc/apt/keyrings/docker.asc
   EOF

   sudo apt update
   sudo apt install -y docker-ce docker-ce-cli containerd.io \
     docker-buildx-plugin docker-compose-plugin
   ```

2. Let your user reach the Docker socket without `sudo`. The Decepticon launcher
   needs this.

   ```bash
   sudo usermod -aG docker "$USER"
   ```

   Log out and back in. Membership in `docker` is equivalent to root on this VM,
   so add only the lab operator.

3. Verify:

   ```bash
   docker --version
   docker compose version
   docker run --rm hello-world
   ```

**Checkpoint:** `hello-world` prints "Hello from Docker!" without `sudo`.
Take a snapshot named `01-docker-baseline`.

## 5. Network isolation

### 5.1 Hypervisor

1. Create a host-only (or internal) network for `<LAB_CIDR>`. Give it no gateway
   and no route to any production, corporate or client network.
2. Attach targets to that network **only**.
3. Give the Decepticon VM two NICs: the lab network and a NAT uplink. Do not
   bridge the uplink to a production LAN.

A NAT uplink can still reach private networks the hypervisor host can reach,
including over a VPN. The egress filter below blocks that path. Disconnect VPNs
on the hypervisor host during runs.

### 5.2 Egress filter

Docker traffic bypasses ordinary `ufw` rules, so the filter goes in Docker's
`DOCKER-USER` chain. Containers may then reach the lab segment, DNS and public
HTTPS. Private address ranges and everything else on the uplink are dropped.

1. Create the script and set the four values at the top. Find interface names
   with `ip -br addr` and the resolver with `resolvectl status`.

   ```bash
   sudo tee /usr/local/sbin/lab-egress.sh >/dev/null <<'EOF'
   #!/usr/bin/env bash
   set -euo pipefail

   UPLINK_IF="<UPLINK_IF>"
   LAB_IF="<LAB_IF>"
   LAB_CIDR="<LAB_CIDR>"
   DNS_IP="<DNS_IP>"

   ipt() { iptables -w "$@"; }

   ipt -N DOCKER-USER 2>/dev/null || true
   ipt -N LAB-EGRESS 2>/dev/null || true
   ipt -F LAB-EGRESS

   # Lab interface: only the lab segment.
   ipt -A LAB-EGRESS -o "$LAB_IF" -d "$LAB_CIDR" -j RETURN
   ipt -A LAB-EGRESS -o "$LAB_IF" -j DROP

   # Uplink: DNS, then no private ranges, then HTTPS only.
   ipt -A LAB-EGRESS -o "$UPLINK_IF" -d "$DNS_IP" -p udp --dport 53 -j RETURN
   ipt -A LAB-EGRESS -o "$UPLINK_IF" -d "$DNS_IP" -p tcp --dport 53 -j RETURN
   for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16; do
     ipt -A LAB-EGRESS -o "$UPLINK_IF" -d "$net" -j DROP
   done
   ipt -A LAB-EGRESS -o "$UPLINK_IF" -p tcp --dport 443 -j RETURN
   ipt -A LAB-EGRESS -o "$UPLINK_IF" -j DROP

   ipt -C DOCKER-USER -j LAB-EGRESS 2>/dev/null || ipt -I DOCKER-USER 1 -j LAB-EGRESS
   EOF
   sudo chmod 0755 /usr/local/sbin/lab-egress.sh
   sudoedit /usr/local/sbin/lab-egress.sh
   ```

2. Apply it at every boot, after Docker starts:

   ```bash
   sudo tee /etc/systemd/system/lab-egress.service >/dev/null <<'EOF'
   [Unit]
   Description=Decepticon lab egress filter
   After=docker.service
   Requires=docker.service
   PartOf=docker.service

   [Service]
   Type=oneshot
   ExecStart=/usr/local/sbin/lab-egress.sh
   RemainAfterExit=yes

   [Install]
   WantedBy=multi-user.target docker.service
   EOF
   sudo systemctl daemon-reload
   sudo systemctl enable --now lab-egress.service
   sudo iptables -L DOCKER-USER -n -v
   sudo iptables -L LAB-EGRESS -n -v
   ```

3. Test from a container. Pick a private address outside the lab that the VM
   itself can reach, such as the uplink gateway, for `<PRIVATE_IP>`.

   ```bash
   # Expected: an HTTP status line
   docker run --rm curlimages/curl -sSI -m 10 https://github.com | head -1
   # Expected: both time out
   docker run --rm curlimages/curl -sS -m 10 http://example.com
   docker run --rm curlimages/curl -sSk -m 10 https://<PRIVATE_IP>
   ```

**Limits of this filter**

- It allows HTTPS to any public address, not only the LLM provider. To allow only
  the provider's hostname, put the uplink behind a firewall or proxy that filters
  by domain. Allow the install hosts (`decepticon.red`, `github.com`,
  `api.github.com`, `raw.githubusercontent.com`, GitHub's release and container
  registries, and Docker Hub) during build, then remove them.
- It covers container traffic, not processes run directly on the VM.
- It covers IPv4. Disable IPv6 on the uplink.
- A resolver on the VM itself is not matched by this chain. If container DNS
  fails, check `<DNS_IP>` first.

### 5.3 Sliver C2

Decepticon bundles the Sliver C2 framework, which its orchestrator can start on
demand on `sandbox-net`. Treat it as a live C2 server: never publish its ports
beyond the lab segment, never forward ports to it, and destroy implants by
reverting target snapshots.

## 6. Install Decepticon

1. Download the installer and **read it before running it**. Do not pipe it
   straight into a shell.

   ```bash
   curl -fsSL https://decepticon.red/install -o /tmp/decepticon-install.sh
   less /tmp/decepticon-install.sh
   ```

   Confirm that it downloads only from the `BitterSecurity/Decepticon` GitHub
   repository and its container images, and that checksum verification is on.
   Never set `DECEPTICON_SKIP_VERIFY=1`.

2. Run the reviewed file, pinned to the release this SOP covers:

   ```bash
   VERSION=2.2.2 bash /tmp/decepticon-install.sh
   exec "$SHELL"
   decepticon --version
   ```

The stack installs to `~/.decepticon` and the launcher to `~/.local/bin`.

**If it stops at "Downloading configuration files..." with `curl: (22) ... 503`,**
the download host is temporarily unavailable. Wait a few minutes and run the same
command again. `decepticon: command not found` right after this error means the
install did not finish.

**Checkpoint:** `decepticon --version` reports `2.2.2`. Take a snapshot named
`02-decepticon-installed`, before any credentials are on the VM.

## 7. Choose an LLM provider

| Option | Advantages | Tradeoffs |
|---|---|---|
| **API key** (default for SGV work) | Simplest setup and strong model quality; billing and terms suit business use | Pay per token, and autonomous runs use many; prompts and tool output go to the provider |
| **Subscription OAuth** | No per-token bill | Rate limits; provider terms may not allow it (see below); data still goes to the provider |
| **Local Ollama** | Prompts and results stay in the lab; works offline | Needs a tool-capable model; slow without a GPU; weaker results |

- **Check provider terms first.** Anthropic, for example, says subscription OAuth
  is for Claude Code and its other native applications, and directs developers to
  [API keys](https://code.claude.com/docs/en/legal-and-compliance). Also check the
  provider's usage policy for security testing.
- **Check the RoE.** With a cloud provider, target data leaves the lab. If the RoE
  does not allow that, use Ollama.
- **Set a spend limit** on a dedicated API key, and revoke the key at teardown.

For Ollama, pull a model whose `ollama show` output lists `tools`
(upstream suggests `qwen3-coder:30b`). Containers cannot reach Ollama's default
loopback listener. Bind it so they can, and block port 11434 on both `<LAB_IF>`
and `<UPLINK_IF>`. Size the VM for the model; the 16 GB / 40 GB standard is too
small for a 30B model.

## 8. Configure

Run the wizard and enter credentials only in the VM terminal:

```bash
decepticon onboard
```

| Screen | Selection |
|---|---|
| Credentials | Your provider. Press **Space** to tick it, then **Enter** |
| Model profile | `test` for the first run (cheapest); `eco` for normal work |
| LangSmith / observability | No |
| Telemetry | **No, keep it off** |

Settings are saved to `~/.decepticon/.env`. Restrict the file:

```bash
chmod 600 ~/.decepticon/.env
```

## 9. Turn telemetry off (required)

Do this **before the first launch**, whatever you chose in the wizard. Upstream
documents telemetry as opt-in, but during this lab's build the finished
configuration contained `DECEPTICON_TELEMETRY=research`. That mode sends
objectives, commands, agent reasoning and observations to the maintainers.
Identifiers are masked by pattern matching, which upstream says is not
anonymization.

```bash
ENV_FILE=~/.decepticon/.env
sed -i -E '/^(DECEPTICON_TELEMETRY|DO_NOT_TRACK)=/d' "$ENV_FILE"
printf '\nDECEPTICON_TELEMETRY=off\nDO_NOT_TRACK=1\n' >> "$ENV_FILE"
grep -E '^(DECEPTICON_TELEMETRY|DO_NOT_TRACK)=' "$ENV_FILE"
```

**Checkpoint:** the output is exactly:

```text
DECEPTICON_TELEMETRY=off
DO_NOT_TRACK=1
```

A `DECEPTICON_TELEMETRY_ENDPOINT` line may remain. `DO_NOT_TRACK=1` forces
telemetry off regardless. Repeat this check after every onboard or update.

## 10. Bring up the stack

```bash
decepticon
```

The launcher starts PostgreSQL, LiteLLM, Neo4j, the Kali sandbox, LangGraph and
then the CLI, waiting for health checks. The first start takes a few minutes.

**Checkpoint:** the engagement picker appears. If a service fails, use a second
terminal:

```bash
decepticon status
decepticon doctor
decepticon logs <service>    # litellm, postgres, neo4j, sandbox or langgraph
```

## 11. How engagements work

An **engagement** is one scoped job. **Creating it with a scope is the
authorization**: the target list you confirm becomes the machine-readable RoE in
`plan/roe.json`, with a seven-day window. Red mode checks that scope on its tool
calls.

Treat the scope check as a guardrail, not a firewall. Upstream documents that
target detection in shell commands is best-effort, so the network isolation in
section 5 must hold by itself.

| Mode | Behavior |
|---|---|
| **Plan** | Discussion and planning documents only. No offensive execution |
| **Red** | Autonomous offensive execution against the approved scope |
| **Blue** | Defensive investigation. Needs a connected local sensor |

> **New engagements open in Red mode.** Switch to Plan before typing anything else.

In Red mode an orchestrator breaks the objective into tasks and hands them to
specialist agents:

```text
Recon -> Scanner -> Exploit -> Post-exploit (privesc, lateral movement, C2) -> Analyst report
```

Active Directory, cloud and reversing specialists join when relevant. The order
can change with the evidence. Findings are recorded in Neo4j, and the Analyst
writes the report. Workspaces are stored under `~/.decepticon/workspace`.

## 12. Validation checklist

### Phase A: platform (no target)

- [ ] `docker run --rm hello-world` works without `sudo`
- [ ] Egress tests in section 5.2 give the expected results
- [ ] `decepticon --version` reports the pinned release
- [ ] Telemetry check in section 9 shows `off` and `1`
- [ ] The stack reaches the engagement picker

### Phase B: model path (Plan mode)

- [ ] Create an engagement: name `smoke-test`, scope `127.0.0.1`, no exclusions.
      Names are 3 to 60 characters: lowercase letters, digits and internal hyphens
- [ ] Review the scope and press **`y`**. The highlighted default is Cancel
- [ ] At the Decepticon prompt, not the Ubuntu shell, enter `/mode plan` and
      confirm the footer shows Plan
- [ ] Send: `Summarize the general phases of a web application security assessment.`
- [ ] A coherent answer streams back. An authentication or model error points to
      sections 7 and 8

### Phase C: first Red run (vulnerable target only)

- [ ] Build a target VM on the lab segment: OWASP Juice Shop or DVWA for a first
      run, Metasploitable for a full host
- [ ] Install the target software, then remove its uplink NIC before the run
- [ ] Record written authorization, even for an internal lab
- [ ] Snapshot **both** VMs
- [ ] Create an engagement scoped to `<TARGET_IP>` only, and read the normalized
      scope before confirming
- [ ] In Plan mode, ask for an approach and review it
- [ ] Enter `/mode red`, give one bounded objective, and stay at the console
- [ ] Review findings and the report, export evidence, then revert the target

## 13. Operating rules

1. **Authorization first.** No Red run without written authorization covering the
   target, dates and techniques. Honor every RoE exclusion.
2. **Snapshot before every Red run.** The agent changes targets.
3. **Do not leave Red unattended.** Press **Ctrl+C** to pause, and again within
   half a second to cancel. From another terminal, use
   `decepticon cancel <engagement>`. `/quit` only closes the chat; work continues.
4. **In an emergency, cut the network first.** Disconnect both VM NICs in the
   hypervisor, then run `decepticon stop`.
5. **Expect AV/EDR alerts.** The images contain real attack tools, so `HackTool`
   and `PUA` detections are accurate, not false positives. Keep the lab off
   managed endpoints instead of adding exclusions to them.
6. **Use one lab instance per client.** Engagements on the same host share one
   sandbox, including its processes and `/tmp`.
7. **Update deliberately.** Snapshot, read the release notes, run
   `decepticon update`, then repeat sections 9 and 12. Upstream is replacing its
   runtime, so later versions may differ from this SOP.

## 14. Shutdown and teardown

```bash
decepticon stop                          # Stop services, keep data
decepticon remove --preserve-workspace   # Back up engagement data, then uninstall
```

At the end of an engagement:

- [ ] Move evidence and reports to the client's approved store
- [ ] Revoke the API key or sign out of the OAuth session
- [ ] Revert or delete target VMs
- [ ] Delete the Decepticon VM **and its snapshots**, since later snapshots can
      hold credentials and client data
- [ ] Record the teardown date in the engagement file

## 15. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `permission denied ... docker.sock` | The new group is not active. Log out and back in (section 4) |
| `curl: (22) ... 503` during install | Temporary download failure. Rerun the installer (section 6) |
| `decepticon: command not found` | Run `exec "$SHELL"`. If it persists, the install did not finish |
| `setup cancelled: user aborted` | The wizard was interrupted and saved nothing. Rerun `decepticon onboard` |
| `engagement name must be 3-60 chars` | Use lowercase letters, digits and internal hyphens |
| `scope review rejected` | Cancel was selected. Create it again and press `y` |
| `bash: /mode: No such file or directory` | Slash commands work only inside the Decepticon CLI |
| `decepticon-cli: command not found` | Not installed on the host. Edit `.env` (section 9) |
| Image pull or model call times out | Check the egress filter, proxy allowlist and `<DNS_IP>` (section 5) |

## 16. Build status and references

The build behind this SOP reached the engagement picker and opened a `smoke-test`
engagement scoped to `127.0.0.1` on 2026-12-27. Still to be confirmed on the lab
VM: the egress filter (section 5.2), the Plan mode response (Phase B) and the
first Red run (Phase C).

- [Decepticon `v2.2.2` source and docs](https://github.com/BitterSecurity/Decepticon/tree/v2.2.2)
- [Setup guide](https://github.com/BitterSecurity/Decepticon/blob/v2.2.2/docs/setup-guide.md)
- [Architecture](https://github.com/BitterSecurity/Decepticon/blob/v2.2.2/docs/architecture.md)
- [RoE enforcement and its limits](https://github.com/BitterSecurity/Decepticon/blob/v2.2.2/docs/security/roe-machine-enforcement.md)
- [Telemetry policy](https://github.com/BitterSecurity/Decepticon/blob/v2.2.2/TELEMETRY.md)
- [Docker packet filtering](https://docs.docker.com/engine/network/packet-filtering-firewalls/)

### Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-12-27 | Initial draft |
