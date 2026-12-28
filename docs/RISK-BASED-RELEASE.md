# Risk plan

`release/risk-policy.json` maps every path to the components it belongs to, and every component to risk groups. The plan compares the release with the last published one (or, before the first release, with `initialBaseline`) and adds the groups of all changed components together.

| Group | About |
|---|---|
| R-LINUX | The real Linux agent and Guard, amd64 and arm64 |
| R-WINDOWS | Agent, Guard, task and packages on Windows |
| R-SERVER | Server, database, upgrade and transport |
| R-UI | Pages in a real browser |
| R-BUILD | Packages, toolchains and dependencies |
| R-INTEGRATION | The integration image, G01–G09 |
| R-SECURITY | Boundaries and refusals |
| R-POLICY | The release chain itself |

**The plan never skips a test.** The complete CI runs all groups for the commit that is released, because that takes less than an hour and no selection can then be wrong. The plan tells you what the change touches, whether the control chain needs a new approval ([PRODUCTION-RELEASE.md](PRODUCTION-RELEASE.md), *The approved policy*), and whether package inputs changed. The gate calculates it again from Git and refuses evidence with another plan or a group without a mandatory test.

Every group, whatever the change is, when

- a path has no component, or is a link instead of a file,
- the history cannot be compared: a shallow clone, a commit that is no ancestor, an unreadable ledger,
- workflows, gate, policy, tests or lab code changed.

A renamed file counts at both places. There is no "low risk" that lets something through.

```bash
python3 -I scripts/risk-release.py plan --commit "$(git rev-parse HEAD)" --summary
```

The same text is in the summary of every CI run and in the job `plan` of a release.
