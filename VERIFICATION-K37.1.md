# K37.1 workflow validation correction

Source: operator-provided Git archive of K37. Both production workflows now initialize DOCKER_CONFIG in a runner step via GITHUB_ENV, using RUNNER_TEMP. Cleanup uses explicit runner-local paths. The ordinary Linux CI job installs actionlint v1.7.7 and checks every workflow; shellcheck and pyflakes integration are disabled to scope this check to Actions syntax and semantics. No runtime, agent, Guard, signing policy or release-gate code changed.

Local production-pipeline and ci-workflow regression suites passed. Full release-gate rerun was blocked by local staging permissions and subsequently timed out with a protected home. Local actionlint installation was blocked by network/DNS access; actual actionlint and GitHub workflow execution remain mandatory before release. No production approval is implied.

The archive contains tracked source only, without Git history. Remote Git objects and commit metadata are outside this archive's audit scope.
