# What must be tested again

The first release of a generation needs complete, current evidence. Later releases may reuse original signed platform documents, if nothing that can affect the platform changed.

## The rule

`release/risk-policy.json` maps every path to a component and the platform families it can affect. The first match decides; an unknown path affects all. For each family the digest of all affecting files (mode, path, content) is compared between the evidence commit and the release commit.

Some changes cannot alter a platform but do change the server that its agent talks to. For them one named platform of each family (the sentinel) is tested again and the others keep their evidence.

| Component | Tested again | Sentinel only | Why |
|---|---|---|---|
| `documentation` | nothing |  | Read by people only. Nothing executes it and no package or image contains it. |
| `release-identity` | everything |  | Agent, Guard and protocol versions and every server dependency. The product version alone is removed before comparison. |
| `server-image` | everything |  | Builds agents, packages and image. Only the digest-pinned Node and Trivy references are removed here; they are compared as server-runtime. |
| `interface` | server image |  | Pages in the browser of an administrator. They use the same documented server calls as the lab; agents never load them. The browser and refresh cases of the server image are run for every release. |
| `server-process` | server image | Ubuntu 24.04 and Windows Server 2025 | Not part of the agent protocol, but loaded in the process that answers agents: a fault can stop or slow every contact. One real agent of each family must therefore meet the new server. |
| `server-deployment` | server image |  | Configuration files, not code. They decide how the server is reached; the proxy and direct-access cases of the server image cover that for every release. |
| `server-agent-protocol` | everything |  | Everything an agent can observe: calls, jobs, inventory, transport, database. |
| `agent-linux` | Linux, server image |  | Contained in Linux packages only. |
| `agent-windows` | Windows, server image |  | Contained in Windows packages only. |
| `guard` | everything |  | The local security boundary on every platform. |
| `packages-and-signing` | everything |  | Content, format or signature of every package. |
| `native-tests-linux` | Linux |  | The implementation of the Linux evidence itself. |
| `native-tests-windows` | Windows, server image |  | The implementation of the Windows evidence, including the PowerShell suites that are acceptance cases. |
| `native-tests-shared` | everything |  | How native evidence is made and recorded. |
| `release-policy` | everything |  | What evidence is demanded and how it is judged. |
| `delivery-chain` | server image |  | Builds and publishes; it cannot change what was tested, because reuse also demands byte-identical signed packages, and image, provenance, scan and CI are verified again for every release. A changed gate, requirement or packaging script is not in this class. |
| `regression-tests` | server image |  | Produce no native evidence. CI runs them again on the release commit, and ci-linux and ci-windows are mandatory for every release. Weakened tests are caught by review (CODEOWNERS), not by repeating a virtual machine test. |
| `server-runtime` (Node and Trivy references in the Dockerfile) | server image | Ubuntu 24.04 and Windows Server 2025 | A new Node.js is a new HTTP, TLS and SQLite under the server. One real agent of each family must meet it. |

The first column names the entries of `release/risk-policy.json`; the reasons are kept there, and a test refuses an unclassified file or a module of the server process that is treated as interface only.

The server image is never reused. The unit of reuse is one platform document, unchanged, with its signature and logs: a smaller unit would need trust in how results are combined.

## What the gate checks before it accepts a reused document

1. Valid signature of the pinned acceptance key; logs match their hashes; every required case PASS.
2. The evidence commit is an ancestor of the release commit, in a complete clone.
3. Equal family digest, and for a sentinel platform also equal sentinel digest: component content, dependencies and test implementation.
4. Byte-identical signed package and launcher: signing, trust root and version are part of those bytes.
5. Same agent, Guard and protocol version; same requirements, risk policy and trust roots.
6. Same platform, operating system range, architecture and kind of machine.
7. Finished within the last 180 days (`maxAgeDays`).

Any failure or doubt means: run the platform again. No waiver and no result moves to another candidate by itself.

## Plan

`python3 -I scripts/risk-release.py --base <evidence commit> --commit <release commit>`, or the workflow *Risk-based acceptance plan*. The plan names components and platforms; it approves nothing.

## Periodic full regression

Operating systems change without a commit in this repository, so unchanged code is not proof for ever. Run the complete lab

- before the first release of a generation and before each release with a new minor number,
- at least every six months (the 180 days above enforce it for a release),
- after a new version of a supported operating system, and after a security incident in Home, its build chain or a key.

With the lab this is machine time, not work time. A monthly run of the unattended part against the current release finds distribution changes early; it is information, not evidence.
