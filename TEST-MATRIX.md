# Patchplan Home 3.3.0 – testmatris

**Status: UTVECKLINGSKANDIDAT – EJ RELEASEGODKÄND.** Uppdaterad efter korsgranskningarna K-01–K-09 (CROSSREVIEW-RESPONSE.md) och K-10–K-13 (CROSSREVIEW-RESPONSE-K10-K13.md). Patchplan Home 3.2.3 är officiell baseline. Native-matrisen, Docker-bygget, CI och produktionssignering är BLOCKED i arbetsmiljön.

Resultatvärden: **PASS** betyder att testet körts här och lyckats. **FAIL** betyder att det körts och misslyckats. **BLOCKED** betyder att miljö saknas; det räknas aldrig som PASS. **NOT APPLICABLE** anges med motivering. Mock och korskompilering är inte native.

## Arbetsmiljö

| Post | Värde |
|---|---|
| OS | Ubuntu 24.04.5 LTS (container), kärna 6.18.44, ingen systemd som PID 1 |
| Node.js | v22.23.5. Imagen använder `node:26-bookworm-slim`. |
| Go | go1.24.7. Imagen och CI använder `golang:1.27.5`; Go 1.27 kan inte hämtas här, eftersom proxy.golang.org inte nås. |
| Python | 3.13.18. Paketsteget i imagen använder `python:3.12-slim`. |
| OpenSSL | 3.0.13 |
| Docker | CLI 29.10.1 och Compose v5.8.1 finns, men ingen daemon. Därför bara `compose config`. |
| PowerShell, Windows | Saknas. Installation av PowerShell 7 stoppades av sessionens säkerhetsspärr. |
| Commit | Se `git log`. Matrisen gäller HEAD i leveransens ZIP. |

## Automatiska sviter (körda här)

| # | Svit | Kommando | Resultat | Omfattning |
|---|---|---|---|---|
| A1 | Node, alla sviter | `PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs` | **PASS 130/130** | schedule-claim 81, integrations 8, network-boundary 6, frontend-safety 5, job-integrity 5, login-limits 5 (K-08), home-package 3 (K-06), server-lock 3, smtp 3, trivy-limits 3 (K-07), windows-central 3, home-https 2, dst 1, home-download 1, operations-health 1 |
| A2 | Guard (Go) | `cd guard && go test ./...` | **PASS** (15 testfunktioner) | Strikt JSON, policy, replay-gräns, frekvens, release-verify (även signerat men ofullständigt Linux- och Windows-paket, K-06), rotation-verify, korskontroll mot Python-verifieraren |
| A3 | release-sign (Go) | `cd tools/release-sign && go test ./...` | **PASS** (2) | Nyckelgenerering, kanonisk signering, nyckel-ID |
| A4 | Windows-motor (Go, paket `job`) | `cd agents/windows/go && go test ./...` | **PASS** (14) | Journal schema 2, karantän, spärr, CLAIM_ABANDONED, leveransklasser, boot-identitet, lång installation som överskrider startfönster och 12 h utan avbrott (K-04) |
| A5 | Windows-motor, korskompilering och vet | `GOOS=windows go vet ./... && GOOS=windows go build -o /dev/null .` | **PASS** (bara kompilering och statisk analys, inte native) | `runner_windows.go`, executor-lås, `--maintenance-check` |
| A6 | Linux-agent (Go) | `cd agents/go && GOTOOLCHAIN=local go test -modfile=alt.mod ./...` plus `go vet` | **PASS** (38), vet utan anmärkning | Executor, journal, spärr, maintenance-check, allowlist, leveransklasser, återhämtning. **Avvikelse:** `alt.mod` (go 1.24) ersätter `go 1.27` lokalt. |
| A7 | Releaseverifiering (Python) | `python3 -I scripts/release-verify.test.py` | **PASS** (7 avsnitt) | RFC 8032-vektorer, OpenSSL-korskontroll, Go-signerat dokument, egen nyckel hos servern, förfalskat nyckel-ID, fel mål/edition, downgrade, manipulering, extra/saknade filer, länkar, dubbletter, ZIP-traversal; K-06: signerade men ofullständiga paket (Linux, Windows, fel arkitektur) och index (ofullständigt, saknad launcher, dubblett, skiftlägeskollision, ordning, okänt fält, edition, sökväg, storlekar, annan release, dubbel nyckel) |
| A8 | Release gate | `python3 -I scripts/release-gate.test.py` | **PASS** | K-06: 15 felaktiga releaseuppsättningar, de flesta med giltig ägarsignatur. K-03/K-12: 7 godtagna och 49 nekade Dockerfile-fall (tabbar, blandade blanksteg, skiftläge, fortsättningar med kommentarer, JSON-former, flaggor, direktiv, externa frontends, lokala ARG, steg, digests) plus repots Dockerfile. K-01: 25+ evidensfall (bland annat minimal PASS-JSON, fel commit och versioner, saknad plattform och testfall, dubbletter, BLOCKED/SKIPPED, artefakthash, manipulerad eller osignerad evidens, ingen förtroendekedja, syntetisk evidens). K-13: 48 nekade och 2 godtagna fall (v1-evidens, Dockerfile-hash och -namn, källträd, mål/plattform, build-argument, byggkontexter, provenance i SLSA v0.2 och v1, avvikande basbildsdigests, index/manifest/image-ID, tagg, skanning av annan image, gammal skanning, CRITICAL med och utan undantag, loggar från annat bygge). Inspelningsverktyget ger godtagbar evidens, även för server-image. CLI från ett engångsförråd med committad, pinnad fixture-Dockerfile: positiv väg PASS och skriver ut godkänd manifestdigest; alternativ, symlänkad, ocommittad och borttagen Dockerfile, ändrad Dockerfile eller källkod efter evidensen, opinnad Dockerfile och syntetisk evidens nekas. Fem mutationer av nya kontroller dödas av testerna. |
| A9 | Paketbygge | `python3 -I scripts/home-build.test.py` | **PASS** (2) | Signerat bygge, varje ZIP verifieras, indexet täcker alla filer, nyckel i källträdet nekas |
| A10 | Online-launcher | `python3 -I scripts/home-online.test.py` | **PASS** (10) | Exakt hash, manipulering, redirect, felhantering, verifiering före körning |
| A11 | Registrering | `python3 -I scripts/home-enrollment.test.py` | **PASS** (2) | |
| A12 | Lokal Guard-policy | `python3 -I scripts/local-guard-policy.test.py` | **PASS** (4) | |
| A13 | Reproducerbarhet | `python3 -I scripts/reproducible-build.test.py` | **PASS** | Två rena byggen ger 16 identiska filer (go1.24.7; avvikelse mot 1.27.5) |
| A14 | Delade källor | `python3 -I scripts/check-shared-sources.py` | **PASS** | `shared_strict.go` identisk i tre moduler; releaseinnehållsdefinitionen identisk på fyra ställen (K-06) |
| A15 | PowerShell-struktur | `python3 -I scripts/check-ps-structure.py agents/windows/*.ps1 packaging/*.ps1 scripts/*.ps1` | **PASS** (22 filer) | Endast parentes-, klammer- och strängstruktur. **Ingen PowerShell-parser, ingen körning.** |
| A16 | Git-innehåll | `python3 -I scripts/check-git-files.py` | **PASS** (spårade filer kontrollerade) | Inga nycklar, databaser, node_modules eller .env |
| A17 | Isolerad Linux-installation (chroot, user namespace) | `unshare -Ur python3 -I scripts/home-setup-isolated.test.py` | **PASS** (6 avsnitt) | /tmp-skydd, manipulerat paket, 401, Guard-fel, återhämtning, idempotens, runtime-manipulering, Inventory, symlänkar, offline repair, manipulerade maint-filer, server med egen nyckel nekas, misslyckad uppgradering lämnar allt oförändrat, signerad uppgradering, ingen downgrade, lokalt verifierad rollback, krasch under uppgradering, offline-avinstallation nekar under möjlig mutation |
| A18 | Migrering från 3.2.3 (chroot) | `PATCHPLAN_HOME_PREVIOUS_ZIP=<3.2.3-zip> unshare -Ur python3 -I scripts/home-setup-isolated.test.py` | **PASS** (8 avsnitt) | 3.1.11-fixture från 3.2.3-källan: Resume utan byte av manifest eller token, uppgradering, rollback, bevarad policy, token och replay |
| A19 | Compose-konfiguration | `docker compose -f compose.yaml [-f compose.home-https.yaml \| -f compose.secrets.yaml] config -q` | **PASS** (rendering) | Bara konfiguration; ingen container startad |
| A20 | Beroendeaudit (npm) | `npm audit --omit=dev --json` | **PASS**: 0 sårbarheter i 7 produktionsberoenden | Mot npm-registret |
| A21 | govulncheck (Go) | `go install golang.org/x/vuln/cmd/govulncheck@v1.1.4` | **BLOCKED** | proxy.golang.org går inte att nå. Go-modulerna har inga externa beroenden. |
| A22 | CI-migreringskörare (K-02) | `python3 -I scripts/ci-migration.test.py` | **PASS** | Korrekt baseline och lyckat test ger PASS; saknad baseline ger BLOCKED; manipulerad baseline, misslyckat test, SIGKILL, tidsgräns och exit 0 utan migreringsvariant ger FAIL; workflowen saknar maskering och readiness-jobbet beror på migreringen |
| A23 | Verklig migreringskontroll mot pinnad 3.2.3 (chroot, inte native) | `unshare -Ur python3 -I scripts/ci-migration-test.py --baseline patchplan-home-3.2.3.zip --result …` | **PASS** | `MIGRATION 3.2.3: PASS` med SHA-256 `5e1ea256…b715` |
| A24 | Windows-uppgiftspolicy, statisk (K-04) | `python3 -I scripts/windows-task-policy.test.py` | **PASS** (statisk analys, inte native) | Ingen ändlig gräns, IgnoreNew, normalisering vid installation, uppgradering, resume och repair, ingen stop/kill, execute och WinGet-uppgradering utan timeout |
| A25 | Windows-uppgiftspolicy, PowerShell (K-04) | `scripts/windows-task-policy.test.ps1` | **BLOCKED** | Ingen PowerShell; körs i CI:s Windows-jobb (ej kört) |
| A26 | Dokumenterade shell-kommandon (K-05, K-09) | `bash -n` på alla bash-block i MIGRATION-ROLLBACK.md; rotationsexemplet kört med release-sign | **PASS** (syntax och rotationsexempel) | Docker-kommandona är inte körda (BLOCKED) |
| A28 | Statisk workflowkontroll (K-11, K-13) | `python3 -I scripts/ci-workflow.test.py` | **PASS** | Ingen felmaskering, release-readiness beror på alla jobb, migrerings- och simuleringssviterna är obligatoriska, CI-imagen är ett utvecklingsbygge med sparad metadata, ingen push eller prebuilt-release i CI |
| A29 | Byggstegssimulering, regressionstest (K-10, K-11) | `python3 -I scripts/docker-build-sim.test.py` | **PASS** (simulering, inte Docker-bygge) | packages-prebuilt med signerade paket: PASS; utan `package.json`: fel; angriparsignerat, främmande nyckel, manipulerat, fel komponentversion, ofullständigt: nekas. Byggkontexten innehåller bara `.github/workflows/ci.yml` från `.github`, och sviterna körs där; utan regeln: fel. Kontexten innehåller `compose.yaml` och inga nycklar, databaser, `.env`, `release-packages/` eller `alt.mod`. |
| A30 | Hela byggkedjan, simulering (§6) | `python3 -I scripts/docker-build-sim.py --build-arg PATCHPLAN_PACKAGES=build --inject test-python:agents/go/alt.mod=repo/agents/go/alt.mod` | **PASS** (simulering, inte Docker-bygge) | Filtrerad kontext (moby-mönster), alla COPY-källor finns, steg build, build-args, packages-build, test-node (130 Node-tester) och test-python (alla Python-sviter i steget) körs med värdens verktyg. Noteras, inte verifierat: apt-get-steg, Go-bygget (fixture-binärer; Go-sviterna körs separat i A2–A6), RUN i slutsteget, COPY från den externa trivy-imagen. `alt.mod` injiceras som miljöersättning (Go 1.24) och ingår inte i imagen. Före åtgärden: FAIL, test-node saknade `compose.yaml`. |
| A31 | Slutstegets runtime (§6, simulering) | `npm ci --omit=dev` i kopia av slutstegets `/app`, `hashTree` och `check` ur `scripts/image-integrity.mjs`, importslutning från `server.mjs`, `healthcheck.mjs`, `scripts/*.mjs` | **PASS** (simulering i `/tmp`, inte `/app` i en image) | Inga otillåtna symlänkar, försegling och kontroll stämmer, alla lokala importer och läsfiler finns, `nodemailer` och `pdf-lib` löses upp |
| A32 | Byggkedjans faktiska Docker-bygge | `docker build` / `docker buildx build` | **BLOCKED** | Ingen Docker-daemon och inget registry. A29–A31 är simuleringar och redovisas inte som Docker-bygge. |
| A27 | Basbildsdigests från registry (K-03) | `curl https://registry-1.docker.io/v2/`, `https://ghcr.io/v2/` | **BLOCKED** | Proxyn nekar; inga digests har hittats på |

Chroot-testerna använder en fixture-Guard och en fixture-runtime. Den riktiga Guard och agentens maintenance-check testas i A2 och A6.

## Regressionstest per fynd

| ID | Regressionstest (körda här) | Resultat | Native |
|---|---|---|---|
| H-01 | A7, A9, A17 (server med egen nyckel nekas, manipulerat paket), A2 korskontroll | PASS | Windows-verifieraren (`ReleaseVerify.ps1`): BLOCKED |
| H-02 | `network-boundary.test.mjs` (6): förfalskad `X-Forwarded-Proto`, obetrodd källa, CIDR-normalisering, https utan TLS ger 403, lägen | PASS | Docker-brygga, Synology-proxy och LAN-åtkomst: BLOCKED |
| H-03 | Dockerfile-teststeg och CI-jobb finns. Varje sviter som stegen kör är körd här (A1–A16). | PASS lokalt | `docker build` och CI-körning: BLOCKED |
| H-04 | A4 (CLAIM_ABANDONED), A6, `job-integrity.test.mjs` | PASS | BLOCKED |
| H-05 | A17 (offline repair och avinstallation, manipulerade maint-filer) | PASS (Linux) | Windows `Maint-Windows.ps1`: BLOCKED |
| H-06 | A2 (replay-gräns, frekvens, korrupt gräns ger stängt läge) | PASS | Diskfull på riktigt filsystem: BLOCKED |
| H-07 | A4, A6, `schedule-claim` (localHold är rådgivande, release kräver attest) | PASS | BLOCKED |
| H-08 | `login-limits.test.mjs` (4) | PASS | NOT APPLICABLE (serverlogik) |
| H-09 | `schedule-claim` "Home 3.1.7 keeps polling…" och "server refuses old clients…" (inventory-only, claim nekas, Update required); Guard `version` i A2 | PASS | Riktig 3.1.x-agent mot 3.3.0-server: BLOCKED |
| H-10 | A6 (ingen deadline-kill, executor-unit, failureState), A4 (ingen timeout, executor.lock, MSI-mutex) | PASS | Riktig kärnuppdatering och reboot (Debian/Ubuntu/Rocky), WUA/WinGet: BLOCKED |
| H-11 | A17/A18 (krasch under uppgradering, rollback, manipulerad backup nekas) | PASS (Linux) | Windows `RecoverUpgrade`: BLOCKED. Diskfullt: BLOCKED |
| H-12 | Allowlist-tester i A6 (`authorizedCommand`), `windows-command-policy.test.ps1` (ej körd) | PASS (Linux, enhet) | Körning per pakethanterare: BLOCKED |
| H-13 | `schedule-claim`: restore med revoke, keep med reconciliation (återkallad och borttagen token ersätts), keep utan nuvarande databas nekas, separat pausad databas | PASS | Restore i körande container: BLOCKED |
| H-14 | A1 efter borttagning; `server-lock` "Home has no Enterprise mode" | PASS | NOT APPLICABLE |
| H-15 | `frontend-safety.test.mjs` (5): CSP, inga inline-skript eller -händelser, ingen eval, escaping av agentfält, versionskonsistens; A20 | PASS | Webbläsartest: BLOCKED. Digest-pinning: BLOCKED |
| N-01 | A6 (executor-unitens argument) | PASS (statiskt) | Härdning mot riktiga paket och kärnuppdatering: BLOCKED |
| N-02 | A17, A7 | PASS (Linux) | Windows: BLOCKED |
| N-03 | A6, A4 | PASS | BLOCKED |
| N-04 | A1–A16 täcker levererad kod; legacy- och Enterprise-tester borttagna eller portade | PASS | CI: BLOCKED |
| N-05 | `job-integrity.test.mjs` (lateReport, idempotens, bindning) | PASS | NOT APPLICABLE |
| N-06 | A14, A2, A6, `schedule-claim` (KB-undantag i versaler) | PASS | Runner.ps1 `Test-PackageName`: BLOCKED |
| N-07 | Dokumentation (`docs/SECURITY-MODEL.md`) granskad mot `guard/main.go` och `guard/replay.go` | NOT APPLICABLE (dokumentation) | – |
| N-08 | A4, A6 (leveransklasser), `schedule-claim` (deliveryDiagnostic) | PASS | Runner.ps1: BLOCKED |
| N-09 | Dokumentation; A19 | PASS (konfiguration) | DOCKER-USER-regel på riktig värd: BLOCKED |
| N-10 | `dst.test.mjs` (Europe/Stockholm vår och höst, deduplicering) | PASS | NOT APPLICABLE |
| N-11 | A19 (`compose.secrets.yaml` renderas), `smtp.test.mjs` (`PATCHPLAN_SMTP_PASSWORD_FILE` prioriteras och saknad fil ger tydligt fel). Startvarningen för miljövariabler saknar automatiskt test. | PASS | NOT APPLICABLE |
| N-12 | A1; `frontend-safety` (inga Enterprise-vägar); `integrations` (`signing:true` fäller inte exporten) | PASS | NOT APPLICABLE |
| N-13 | A4 (Go-vägen) | PASS | Runner.ps1: BLOCKED |
| N-14 | A4 (boot-identitet, legacy-jämförelse) | PASS | `PrefetchParameters\BootId` på Windows 11/Server 2022/2025: BLOCKED |
| N-15 | A19 (gränser renderas) | PASS (konfiguration) | Belastningstest: BLOCKED |
| N-16 | A13 | PASS (go1.24.7) | Med Go 1.27.5 och digest-pinnade bilder: BLOCKED |
| K-01 | A8 (evidensfall, inspelningsverktyg, CLI) | PASS | Verklig evidens: BLOCKED (tas fram enligt ACCEPTANCE-TEST-PLAN.md) |
| K-02 | A22, A23 | PASS | CI-körning: BLOCKED |
| K-03 | A8 (Dockerfile-fall) | PASS | Pinnade digests: BLOCKED (inget registry) |
| K-04 | A4, A24 | PASS (Go och statisk) | A25 och native Windows: BLOCKED |
| K-05 | A26 | PASS | – |
| K-06 | A2, A7, A8, A10, `home-package.test.mjs` | PASS | ReleaseVerify.ps1 körning: BLOCKED |
| K-07 | `trivy-limits.test.mjs` (3) | PASS | Belastningstest: BLOCKED |
| K-08 | `login-limits.test.mjs` (K-08-fallet) | PASS | NOT APPLICABLE |
| K-09 | A26 | PASS (syntax) | Körning mot Docker-volymer: BLOCKED |
| K-10 | A29 (packages-prebuilt och gate-scope signing i rekonstruerad stegstruktur) | PASS (simulering) | Faktiskt `docker build --build-arg PATCHPLAN_PACKAGES=prebuilt`: BLOCKED |
| K-11 | A28, A29, A22 | PASS (simulering och statisk) | CI-körning: BLOCKED |
| K-12 | A8 (Dockerfile-fall) | PASS | NOT APPLICABLE |
| K-13 | A8 (K-13-fall, inspelningsverktyg, CLI), A28 | PASS (syntetiska fixtures) | Verkligt buildx-bygge med provenance, registry och Trivy: BLOCKED. Tolkningen av verklig buildx-metadata är inte verifierad mot ett riktigt bygge. |
| §6 byggkedja | A30, A31 | PASS (simulering) | A32 BLOCKED |

## PowerShell-tester (finns, inte körda)

| Test | Resultat | Skäl |
|---|---|---|
| `scripts/windows-task-policy.test.ps1` (K-04), `windows-journal.test.ps1`, `windows-command-policy.test.ps1`, `windows-go-bridge.test.ps1`, `windows-runtime-upgrade.test.ps1`, `windows-signing.test.ps1`, `home-windows-lifecycle.test.ps1`, `home-guard.test.ps1`, `home-tls.test.ps1` | **BLOCKED** | Ingen PowerShell eller Windows. CI-jobbet `windows` i `.github/workflows/ci.yml` kör dem på `windows-latest` med PS 5.1 och 7, men det är inte kört. |

## Native testmatris (enligt specifikationen)

Scenarier per plattform: ren installation, inventering, lokal policy, patch, reboot, timeout, avbrutet jobb, agentkrasch, offline repair och avinstallation, signerad uppgradering, rollback, återkallad token och manipulerat paket.

| Plattform | Pakethanterare / init | Resultat | Skäl |
|---|---|---|---|
| Debian 12 och 13 | APT / systemd, kärnuppdatering | **BLOCKED** | Ingen VM; ingen systemd som PID 1 |
| Ubuntu 24.04 | APT / systemd, kärnuppdatering | **BLOCKED** | Containern är Ubuntu 24.04 men saknar systemd och riktiga paketjobb som root |
| Rocky Linux | DNF/RPM / SELinux | **BLOCKED** | Ingen VM |
| Fedora | DNF5 | **BLOCKED** | Ingen VM |
| Alpine | APK / OpenRC | **BLOCKED** | Ingen VM |
| openSUSE Leap | Zypper | **BLOCKED** | Ingen VM |
| Windows 11 | WUA, WinGet, PS 5.1/7 | **BLOCKED** | Ingen Windows |
| Windows Server 2022 och 2025 | WUA, PS 5.1/7 | **BLOCKED** | Ingen Windows |

Övriga krav i specifikationen:

| Krav | Resultat | Skäl |
|---|---|---|
| Migrering från 3.2.3 med realistiska fixtures | **PASS** i chroot (A18), **BLOCKED** native | |
| Backup och restore under jobb | **PASS** in-process (H-13-testerna), **BLOCKED** i container | Ingen daemon |
| Docker full build och image-skanning | **BLOCKED** | Ingen daemon och inget registry |
| Synology TLS och proxyisolering | **BLOCKED** | Ingen Synology eller LAN |
| Webbläsartest | **BLOCKED** | Ingen webbläsare mot körande server |
| Negativt test mot komprometterad server och stulen token | **PASS** för det som går att köra in-process och i chroot: server med egen nyckel (A17), förfalskade headers (H-02), stulen token begränsad till sin host och kanal (`schedule-claim`). **BLOCKED** i isolerad nätmiljö. | |
| Produktionssignering | **NOT APPLICABLE** här | Kräver ägarens nyckel. Bara fixture-nycklar används. |

## Slutsats

Alla automatiska sviter som kan köras här passerar, även efter åtgärderna för K-01–K-13. Byggkedjan är simulerad steg för steg (A29–A31), men inget Docker-bygge har körts. Release kräver fortfarande följande, och allt detta är BLOCKED:

- native-matrisen;
- PowerShell-körning och CI, inklusive Windows-jobbet och migreringsjobbet;
- Docker-bygget med image-skanning;
- digest-pinnade basbilder och Go 1.27.5;
- signerad acceptansevidens för varje obligatorisk plattform;
- signering med ägarens nyckel.

Leveransen är därför **EJ RELEASEGODKÄND**. `scripts/release-gate.py` med `--dockerfile`, `--evidence`, `--evidence-pubkey` och `--git-commit` nekar den, och det är avsiktligt. ACCEPTANCE-TEST-PLAN.md beskriver hur evidensen tas fram.
