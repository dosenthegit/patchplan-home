# What must be tested again

The first release of a generation needs complete, current evidence. Later releases may reuse original signed platform documents, if nothing that can affect the platform changed.

## The rule

`release/risk-policy.json` maps every path to a component and the platform families it can affect. The first match decides; an unknown path affects all. For each family the digest of all affecting files (mode, path, content) is compared between the evidence commit and the release commit.

| Change | Test again |
|---|---|
| Documentation | server image only |
| GUI, reports | server image, with the GUI cases |
| Server version alone, server operation, base image of the same family | server image |
| Server parts that agents talk to, database | everything |
| Linux agent or its packaging | server image and all Linux platforms |
| Windows agent or its packaging | server image and all Windows platforms |
| Dependencies, Guard, packaging, signing, trust roots, requirements, gate, risk policy | everything |
| Lab cases of a family | that family |
| Workflows, regression tests | server image (it contains the CI results of the new commit) |

The server image is never reused. The unit of reuse is one platform document, unchanged, with its signature and logs: a smaller unit would need trust in how results are combined.

## What the gate checks before it accepts a reused document

1. Valid signature of the pinned acceptance key; logs match their hashes; every required case PASS.
2. The evidence commit is an ancestor of the release commit, in a complete clone.
3. Equal family digest: component content, dependencies and test implementation.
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
