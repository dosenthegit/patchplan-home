# Loggar

Alla loggar är från commit `b55b5e7197b2131233bb5ec4b449226b68d0128e`, 2026-12-30, om inget annat står.

| Fil | Kommando | Slutkod |
|---|---|---|
| `rapid.txt` | Alla steg i `rapid-ci.yml` i en ren klon med `npm ci` | 0 |
| `node-all.tap` | `PATCHPLAN_TIMEZONE=Europe/Stockholm node --test --test-reporter=tap scripts/*.test.mjs` | 0 |
| `agent-container.txt`, `agent/` | `agent-container.test.py --output DIR --base pph-ubuntu:noble --platform ubuntu-24.04` | 0 |
| `real-managers.txt` | `native-partial/all348.sh`: senaste tillåtna mot sex riktiga pakethanterare | 0 |
| `real-managers-exact.txt` | `native-partial/all3.sh`: exakt version mot riktiga APT, DNF, DNF 5 och Zypper | 0 |
| `upgrade-3.4.0-3.4.1.txt` | `upgrade-test/upgrade_348.py` | 0 |
| `upgrade-b396d1c.txt` | `upgrade-test/from_b396d1c.mjs` | 0 |
| `server-upgrade.txt` | `python3 -I lab/server/upgrade.py` | 0 |
| `rc-databases.txt` | Databaser från 0d99b22, ea37f0f, 97c6a43 och b396d1c öppnas av denna kod | 0 |
| `browser-check.txt` | `node scripts/browser-check.mjs` | 0 |
| `release-flow.txt`, `reproducible-build.txt`, `chroot-install.txt` | `scripts/release-flow`, `reproducible-build`, `home-setup-isolated.test.py` | 0 |
| `powershell-7-linux.txt` | Alla `scripts/*.test.ps1` i PowerShell 7.4.6 på Linux | 6 av 18 kräver Windows |
| `windows-go-wine.txt` | Go-testerna för Windows under Wine 9 | 0 |
| `planted-faults.txt` | Ett fel i taget planterat i koden, testerna ska bli röda | alla upptäckta. Ett fel gav en evig slinga i testet och avbröts för hand |
| `model-seeds.txt` | Testet `model` med 20 andra frön (`MODEL_SEEDS`) | 0 |
| `independent-review-on-b396d1c.tap` | Granskarens observationer på b396d1c. Grönt visar att de gamla felen fanns där | 0 |
| `independent-review-on-new-code.tap`, `deep-outcome-on-new-code.tap` | Samma filer oförändrade mot den nya koden. De beskriver gamla fel, så rött är väntat men bevisar inget ensamt. Rättelserna provas i `job-queue.test.mjs` | 1 |
| `deep-outcome-s04-with-change-list.tap` | S04 är fortfarande grönt i filen ovan, för att granskarens testagent inte skickar någon ändringslista (K15). Här skickar den lista, som agent 3.4.1. Då släpps piloten och det gamla felet går inte att återskapa | 1 |
| `guard-binary.txt` | Guard byggd och jämförd med publicerade 3.3.0 | 0 |
| `risk-plan.txt`, `risk-plan.json` | `risk-release.py plan --commit b55b5e7…` | 0 |

Verktyg: Node v26.15.1, go1.27.5, Python 3.12, PowerShell 7.4.6, Docker, Wine 9. Inga hemligheter finns i loggarna. Labbnycklarna skapades för körningen och är inte med. Bilderna i `screenshots/` togs under utvecklingen.
