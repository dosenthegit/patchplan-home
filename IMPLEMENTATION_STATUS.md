# Patchplan Home 3.3.0 – implementationsstatus

**Status: UTVECKLINGSKANDIDAT – EJ RELEASEGODKÄND.** Native-tester, produktionssignering och Go 1.27-verktygskedjan saknas i arbetsmiljön.

Dokumentet uppdateras efter varje etapp och committas tillsammans med koden. Det ska räcka för att återuppta arbetet i en ny session utan att göra om analysen.

## Korsgranskning K-10–K-13 och byggkedjan (klar, levererad som utvecklingskandidat)

Uppdrag: `Patchplan-Home-3.3.0-Uppdrag-Claude-K10-K13.md`. Utgångspunkt: `patchplan-home-3.3.0-dev-crossreview-fixed-EJ-RELEASEGODKAND.zip`, SHA256 `e6c2dc7d51e9d35f9e5f5df624ea269abef48e4546eaa20cd278de246326231f` (verifierad mot SHA256SUMS; trädet är identiskt med `116570a`). Versionerna är oförändrade (server 3.3.0, agent/paket/Guard 3.2.0, API 1). Status: **EJ RELEASEGODKÄND**; 3.2.3 är officiell baseline. Fullständig redovisning per fynd finns i `CROSSREVIEW-RESPONSE-K10-K13.md`; testresultat i `TEST-MATRIX.md` (A8, A28–A32 och K-rader).

| ID | Bekräftat i källkoden | Status | Commit |
|---|---|---|---|
| K-12 | Ja: `FROM\t`, `RUN\t--mount`, JSON-form av `ADD` och `COPY\t--from` gick förbi digestkontrollen | KLAR | `7996a47` |
| K-11 | Ja: `ci-migration.test.py` läste `.github/workflows/ci.yml`, som `.dockerignore` uteslöt | KLAR (simulerat; Docker-bygge och CI BLOCKED) | `02800e4` |
| K-10 | Ja: `packages-prebuilt` kopierade inte `package.json`, som gaten läser i `verify_packages` | KLAR (simulerat; Docker-bygge BLOCKED) | `6f1d74b` |
| §6 | Ja: `test-node` saknade `compose.yaml` (`frontend-safety.test.mjs`); hittat med stegsimulering | KLAR | `02d215c` |
| K-13 | Ja: `--dockerfile` godtog vilken sökväg som helst; evidensen hade bara `image.digest`, utan bindning till Dockerfile, byggkonfiguration eller skanning | KLAR. Verkligt buildx-bygge och skanning: BLOCKED. | `3ab67d5` |

Tekniska beslut:

- **T44.** Den statiska workflowkontrollen (`ci-workflow.test.py`) och den funktionella migreringssviten (`ci-migration.test.py`) är separata. Bara `.github/workflows/ci.yml` släpps in i byggkontexten (en uttrycklig undantagsregel efter allowlistens `*`), så att den statiska kontrollen kan köras i bygget utan att resten av `.github` följer med.
- **T45.** `scripts/docker-build-sim.py` återskapar varje stegs filstruktur med moby-mönstermatchning för `.dockerignore` och kör stegens skript med värdens verktyg. Det är uttryckligen en simulering. apt-get, Go-bygget, slutstegets RUN och COPY från externa imagear noteras som inte verifierade och redovisas aldrig som Docker-bygge.
- **T46.** Evidensschemat höjs till v2 och kravfilen till requirements-v2. v1 nekas med namn, så att gammal evidens aldrig godtas tyst.
- **T47.** `--dockerfile` måste vara förrådets egen `Dockerfile` och byte för byte lika med blobben i `--git-commit`. Pinning kontrolleras på de committade byten. Evidensen bär Dockerfile:ns SHA-256 och commitens git-träd.
- **T48.** Server-image-evidens binder byggmetadata (`buildx --metadata-file`), BuildKit-provenance (SLSA v0.2 eller v1), OCI-index, OCI-manifest och image-ID (konfigurationsdigest) kryptografiskt till varandra. De tre digesttyperna är skilda fält. Bara en digestreferens godkänns, aldrig en tagg.
- **T49.** Trivy-rapporten måste gälla exakt den godkända manifestdigesten och image-ID:t och vara skapad under evidensperioden. CRITICAL kräver skriftligt undantag i evidensen, och undantag utan motsvarande fynd nekas.
- **T50.** Varje server-image-logg måste ha raden `IMAGE <digest>`. Tester från ett annat eller tidigare bygge kan därför inte återanvändas.
- **T51.** Externa byggkontexter (`--build-context`, `context:`-parametrar) och okända frontend-parametrar nekas. Listan över tillåtna parametrar finns i `release/acceptance-requirements.json`.
- **T52.** Positiva CLI-tester körs från ett engångsförråd med en committad, pinnad fixture-Dockerfile. Repots Dockerfile kan inte pinnas här (inget registry), och den positiva vägen testas därmed alltid, också i Docker-steget.

Kvarvarande blockerare: desamma som efter K-01–K-09 (se nedan). Tillkommande restrisk: tolkningen av verklig buildx-metadata och provenance är testad mot fixtures som följer den dokumenterade strukturen, inte mot ett riktigt bygge. Avviker fältplaceringen nekar gaten (fail closed), och kontrollen måste då justeras och granskas.

## Korsgranskning K-01–K-09 (klar, levererad som utvecklingskandidat)

Uppdrag: `/mnt/user-data/uploads/fe3c498f-attachment.txt` (ChatGPT:s korsgranskning). Utgångspunkt: leveransen `6fdfe66` (SHA256 `f2d50f81…b979`). Versionerna är oförändrade (server 3.3.0, agent/paket/Guard 3.2.0, API 1). Status: **EJ RELEASEGODKÄND**; 3.2.3 är officiell baseline. Fullständig redovisning per fynd finns i `CROSSREVIEW-RESPONSE.md`; testresultat i `TEST-MATRIX.md` (A1–A27, K-rader).

| ID | Bekräftat | Status | Commit |
|---|---|---|---|
| K-01 | Ja: gaten godtog `{"result":"PASS","version":…}` | KLAR. Verklig evidens: BLOCKED. | `5f0143a`, `6d3da93` |
| K-02 | Ja: `… \|\| echo "::warning::…"` maskerade ett misslyckat migreringstest | KLAR. CI-körning: BLOCKED. | `dd1103a` |
| K-03 | Ja: prefixmatchning och `${`-referenser hoppades över | KLAR. Pinnade digests: BLOCKED (inget registry). | `5f0143a` |
| K-04 | Ja: `ExecutionTimeLimit` 12 h (R-05/R-W1) | KLAR. PowerShell och native: BLOCKED. | `f0768b2` |
| K-05 | Ja: gate-kommandot saknade `--dockerfile`, och det fanns syntaxfel i dokumenterade block | KLAR | `fe224cf` (+ leverans) |
| K-06 | Ja: index utan fullständighets- eller dubblettkontroll; ofullständiga signerade paket godtogs | KLAR | `d26da1c`, `5f0143a` |
| K-07 | Ja: rapportstorleken kontrollerades efter skrivning | KLAR | `a5496be` |
| K-08 | Ja: råa användarnamn i logg och audit | KLAR | `687adef` |
| K-09 | Ja: `rm -rf ./*` i aktiv volym | KLAR (dokumentation; Docker-körning BLOCKED) | `f915374` |

Tekniska beslut i korsgranskningen:

- **T38.** Installerade verifierare kräver minimimängden av releaseinnehållet; gaten kräver exakt mängd. Skälet är att en senare release ska kunna lägga till filer utan att äldre installerade verktyg vägrar uppgradera.
- **T39.** Evidens godtas bara om den är signerad med en separat acceptansnyckel som pinnas med `--evidence-pubkey`. För CI krävs att ägaren har verifierat en GitHub artifact attestation; Sigstore kan inte verifieras offline i gaten.
- **T40.** Baselinens SHA-256 pinnas i repot (`release/baseline-3.2.3.json`), inte i en CI-variabel. Ett saknat underlag gör CI-jobbet rött (BLOCKED blockerar).
- **T41.** `PATCHPLAN_PACKAGES` är den enda build argument som får förekomma i en image-referens. Den kräver en allowlist i Dockerfile:n och ett valideringssteg i bygget.
- **T42.** Windows-uppgifter har PT0S och IgnoreNew. Befintliga uppgifter normaliseras bara när de inte körs, och deras aktiverade läge bevaras.
- **T43.** Andra användarnamn än det konfigurerade kontot loggas som HMAC med en slumpnyckel per serverstart.

Ändrade och nya filer: se `git diff --stat 6fdfe66 HEAD` och CROSSREVIEW-RESPONSE.md, punkt 5 per fynd.

Kvarvarande blockerare (oförändrade krav för release):

- native-matrisen;
- PowerShell;
- Docker-bygge och CVE-skanning;
- CI, inklusive Windows- och migreringsjobben;
- digest-pinnade basbilder och Go 1.27.5;
- signerad acceptansevidens;
- produktionssignering med ägarens nyckel.

Nästa steg: oberoende korsgranskning och acceptanstestning enligt `ACCEPTANCE-TEST-PLAN.md` (ChatGPT/ägaren). Ingen publicering eller ny baseline utan ägarens godkännande.

## Underlag och spårbarhet

| Post | Värde |
|---|---|
| Källa | `source/patchplan-home-3.2.3.zip`, SHA256 `5e1ea256ae025b4fd272b9ea52a722ad503bda9cf4bc6e49b8314e63ee38b715` (verifierad 2026-12-19) |
| Överlämning | `Patchplan-Home-3.3.0-Claude-Uppdrag.zip`, alla poster i dess `SHA256SUMS` verifierade |
| Styrande specifikation | `IMPLEMENTATION.md` (identisk med bifogad fil). Specifikationen gäller före rapporterna vid konflikt. |
| Evidens | `reports/Claude-review.docx` (granskning 2026-12-19), `reports/ChatGPT-review.docx` (korsgranskning 5.2) |
| Edition | Endast Home. Ingen Enterprise-kod eller infrastruktur får införas. `security.mjs` och `agent-download.mjs` är Enterprise-/legacy-rester som ska reachability-granskas (H-14/N-12) innan de tas bort. |
| Arbetskopia | `/home/claude/v330/repo` (git, gren `main`). `node_modules/` är ignorerad och installeras med `npm ci --ignore-scripts`. |

## Återuppta i ny session

1. Packa upp leveransens ZIP eller använd repot. Kör `git log --oneline` för att se etapperna.
2. `npm ci --ignore-scripts`
3. Node-tester: `PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs`
4. Go-tester: `cd guard && go test ./...`, `cd tools/release-sign && go test ./...`, `cd agents/windows/go && go test ./...` och för Linux-agenten `cd agents/go && go test -modfile=alt.mod ./...`. `alt.mod` är en lokal kopia med `go 1.24` eftersom Go 1.27 inte går att hämta i miljön (avvikelse, se blockerare). Skapa den med `sed 's/^go 1.27$/go 1.24/' go.mod > alt.mod`. Den committas inte.
5. Python-tester: `python3 -I scripts/<namn>.test.py` för release-verify, release-gate, home-build, home-online, home-enrollment, local-guard-policy, reproducible-build, ci-migration, ci-workflow, windows-task-policy och docker-build-sim. Byggkedjans simulering: `python3 -I scripts/docker-build-sim.py --build-arg PATCHPLAN_PACKAGES=build --inject test-python:agents/go/alt.mod=repo/agents/go/alt.mod` (en simulering, inget Docker-bygge). Chroot-testet: `unshare -Ur python3 -I scripts/home-setup-isolated.test.py`, och med migrering från 3.2.3: `PATCHPLAN_HOME_PREVIOUS_ZIP=<handoff>/source/patchplan-home-3.2.3.zip unshare -Ur python3 -I scripts/home-setup-isolated.test.py`. Testerna med signerade byggen kräver `node` (fixture-signeraren) och release-verify kräver `go` och `openssl`.
6. Läs sektionen *Pågående* och *Nästa steg* nedan.

## Etapper och commits

| # | Commit | Innehåll | Fynd |
|---|---|---|---|
| 0 | `c1f6f6a` | Oförändrad 3.2.3-baseline | – |
| 1 | `a4b3730` | Server: late report, attesterad release, lokal spärr som rådgivande status | N-05, H-07 (serverdel), N-08 (serverdel), C |
| 2 | `733b904` | IMPLEMENTATION_STATUS.md | – |
| 3 | `f1c2a1d` | Guard: strikt JSON, grammatik, replay-gräns, release- och rotationsverifiering, version | H-06, N-06 (Guard), H-01 (verifierare), H-09 (Guard) |
| 4 | `a6529f2` | Linux-agent: executor, spärr, journal, leverans, units; server: nya koder och diagnostik | N-01, H-10, N-03, H-04, H-07, N-08, N-06, H-09 |
| 5 | `6e7a814` | Versioner: server 3.3.0, paket 3.2.0, agenter och Guard 3.2.0, API 1 | – |
| 5b | `5c1607d` | Status efter Linux-agentetappen | – |
| 6a | `a59ecca` | Chroot-testet körbart (bibliotek för tilläggsmoduler, loader-cache, rätt stdlib) | Testmiljö |
| 6b | `7d1467c` | Signeringsverktyg, Ed25519-verifierare i Python, lokal trust store, Guard-trustkatalog | H-01, N-02 |
| 6c | `aeacafb` | Linux-agent: `--maintenance-check` | H-04, H-05 |
| 6d | `271c845` | Signerade releaser i hela kedjan, verifierande launcher, offline-underhållsverktyg, migrering från 3.2.3 | H-01, H-05, N-02, H-04 |
| 6e | `fc25b10` | Status efter etapp 6 | – |
| 7a | `2ae7a2b` | Windows Go-motor: journal schema 2, spärr, ingen kill av execute, leveransklasser, boot-identitet | H-10, N-03, H-04, H-07, N-08, N-14, N-06 |
| 7b | `4bf0ec8` | Runner.ps1: spärr, N-13, N-14, leveransklasser, faktisk Guard-version, gemensam grammatik | N-13, N-14, H-07, N-08, H-09, N-06, H-04 |
| 7c | `01a3022` | Windows: PS-verifierare, verifierande launcher, Maint-Windows.ps1, offline-avinstallation | H-01, H-05, N-02 |
| 7d | `e6491ba` | Windows: nyckelrotation och lokal nyckel i maint-verktyget | H-01 |
| 7e | `ddcad5c` | Status efter Windows-etappen | – |
| 8 | `dc709b9` | Nätgräns: faktisk transport per anrop, betrodda proxyadresser, ingen klartextfallback | H-02, N-09 |
| 9a | `702c6db` | Inloggningsgränser per källa och konto | H-08 |
| 9b | `36afb22` | Transaktionssäker uppgradering, återställning efter krasch, lokalt verifierad rollback | H-11 |
| 9c | `f547666` | Restore kräver `--tokens=revoke\|keep` | H-13 |
| 9d | `7e314ac` | Sommartidspolicy | N-10 |
| 9e | `65ccb3f` | Lösenord som filer (compose.secrets.yaml), varning för miljövariabler | N-11 |
| 9f | `199aa8d` | Resursgränser i compose | N-15 |
| 9g | `9e82070` | Reproducerbara paket och test med två rena byggen | N-16 |
| 9h | `d2bdbdc` | Status efter P1/P2 | – |
| 9i | `036e6b1` | install.sh installerar upgrade-linux.py i maint-paketet (missades i 9b) | H-11 |
| 10a | `53e16c6` | Borttagning av oåtkomlig legacy- och Enterprise-kod efter reachability-kontroll | H-14, N-12, N-04 |
| 10b | `b0c35b0` | Windows Setup -Resume/upgrade blockeras inte av en gammal reservation | H-04 |
| 11 | `7f0868d` | Releasekedja: alla sviter i image-bygget och CI, release gate, signerade förbyggda paket | H-03, N-04, H-01 |
| 11b | `237fba8` | Status efter etapp 10–11 | – |
| 12a | `00602e1` | Enterprise-registrerings-UI och serverkoppling borttagna, skärpt CSP, frontend-säkerhetstester | H-15, N-12 |
| 12b | `0067531` | Integrationsexport: Enterprise-frågan mot `signing_agent` borttagen (tabellen finns inte i Home, så `signing:true` fick exporten att fallera) | N-12 |
| 12c | `166c139` | SMTP: Home-meddelande i stället för "Enterprise mode" | N-12 |
| 12d | `933abf3` | `docs/SECURITY-MODEL.md`, `docs/COMPATIBILITY.md`, rättad statusfil (titelraden hade skrivits över i `d2bdbdc`, och flera rader hade inte uppdaterats) | H-09, H-12, N-07 |
| 12e | `682fe47` | Status: hash för 12d | – |
| 13a | `8218b20` | README och CHANGELOG för 3.3.0 (signering, maint, restore, transport, spärrar, äldre anteckningar flyttade) | Leverans |
| 13b | `fd47c3b` | Webbens cacheversion och compose-imagens tagg var kvar på 3.2.3 (en sida på 2.0.98); rättade, med test | Versioner |
| 13c | `b6b8e1b` | Agenter äldre än 3.2.0 är inventory-only | H-09 |
| 13d | `7323e29` | Restore `keep` jämför med den nuvarande databasen | H-13 |
| 13e | `4ffe7cf` | Status efter etapp 13 | – |
| 14a | `4189be8` | Linux-rollback nekar en sparad release från före 3.3.0 (chroot-regression) | H-11 |
| 14b | `1f521a1` | Windows `Maint-Windows -Operation Rollback`; TEST-MATRIX.md och MIGRATION-ROLLBACK.md | H-11, leverans |
| 14c | `d0bcecf` | IMPLEMENTATION-REPORT.md (31 ID, granskningsfynd R-01–R-08) | Leverans |
| 15 | `d26da1c`…`116570a` | Korsgranskning K-01–K-09 (se CROSSREVIEW-RESPONSE.md) | K-01–K-09 |
| 16a | `7996a47` | BuildKit-trogen Dockerfile-tolkning i gaten | K-12 |
| 16b | `02800e4` | Statisk workflowkontroll skild från migreringssviten; bara ci.yml i byggkontexten | K-11 |
| 16c | `6f1d74b` | `package.json` i packages-prebuilt; byggstegssimulator | K-10 |
| 16d | `02d215c` | `compose.yaml` i test-node; simuleringstester | §6 |
| 16e | `3ab67d5` | Gaten binder commit → Dockerfile → bygge → image → skanning (evidens v2) | K-13 |
| 16f | (leveranscommit) | Dokumentation, CROSSREVIEW-RESPONSE-K10-K13.md, status | Leverans |

## Status per fynd

Statusvärden: **KLAR** = implementerat och regressionstestat i den här miljön. **DELVIS** = en del implementerad, resten redovisad. **PÅGÅR** = påbörjat. **EJ PÅBÖRJAD**. **BLOCKERAD** = kräver miljö som saknas. Native-verifiering redovisas separat i testmatrisen och krävs för releasegodkännande oavsett status här.

| ID | Prio | Status | Genomfört | Återstår |
|---|---|---|---|---|
| H-01 | P0-A | KLAR (Linux testat; Windows statiskt, BLOCKED native) | Linux: se 6b/6d. Windows: `ReleaseVerify.ps1` (Ed25519, ZIP, release.json-regler), launcher med inbäddad nyckel och verifierare, Setup.ps1 verifierar sitt paket, maint `Verify`/`Upgrade` via Guard `release-verify`, rotation via Guard `rotation-verify` | Release gate i Docker/CI (E). Native Windows-test. |
| H-02 | P0-D | KLAR (Docker-nätverk ej kört: BLOCKED) | `network-boundary.mjs`: uttryckligt transportläge (tls, loopback-proxy, isolated-http, test-http), forwarded-huvuden bara från betrodda CIDR, https-origin utan TLS ger 403 `transport_not_secure`, ingen klartextfallback. Compose-standard loopback-proxy. Test `network-boundary.test.mjs` | Verifiering med riktig Docker-brygga och proxy |
| H-03 | P0-E | KLAR (Docker och CI ej körda här: BLOCKED) | Dockerfile: hela Go-modulen kopieras (3.2.3 kopierade bara main.go och main_test.go). Varje modul vettas och testas separat, plus Windows cross-vet. Node- och Python-teststeg; slutbilden kräver markörer från alla teststeg. Signerade förbyggda paket (`PATCHPLAN_PACKAGES=prebuilt`). CI: Linux och Windows | Docker-bygget och CI måste köras på en riktig runner |
| H-04 | P0-C | KLAR (Linux testat; Windows Go testat, PS statiskt) | Linux: se 6c/6d. Windows Go: claiming → `CLAIM_ABANDONED` utan nytt claim. Runner.ps1: samma för PS-vägen. Windows-Deployment `Get-HomeRecoveryPlan` (Setup -Resume och upgrade) accepterar claiming och stoppar bara när executor.lock hålls (10b) | Native Windows-test |
| H-05 | P0-A | KLAR (Linux testat; Windows statiskt, BLOCKED native) | Linux: `patchplan-home-maint`. Windows: `Maint-Windows.ps1` (Status, Repair offline, Uninstall, Verify, Upgrade, HoldStatus, ReleaseHold, TrustRotate, TrustAddLocal), Uninstall-Runner offline med bevarad evidens, launcher på 3.3.0+-host ger bara lokala kommandon, GUI visar dem | Native Windows-test |
| H-06 | P1 | KLAR (Guard) | `guard/replay.go`: markörer `u-<deadline>-<id>` under exklusivt lås; rensning först efter att en beständig och monoton gräns sparats; legacy `used-<id>` viks in; diskfull/korrupt gräns ger stängt läge | Native-test av diskfull på riktig fs |
| H-07 | P0-C | KLAR (Linux testat; Windows Go testat, PS statiskt) | Server: rådgivande `localHold`. Linux: se etapp 4. Windows Go: strikt journal, karantän + hold, `OUTCOME_UNKNOWN`. Runner.ps1: `hold.json`, `localHold` i poll, erbjudanden ignoreras vid spärr eller väntande journal, karantän av oläsbar PS-journal. Hävning endast lokalt (`Maint-Windows.ps1 -Operation ReleaseHold`) | Native Windows-test |
| H-08 | P1 | KLAR | `home-login.mjs` `loginLimiter`: gränser per källa och per konto, begränsat minne, revision i `security_audit`. Test `login-limits.test.mjs` | – |
| H-09 | P1 | KLAR | Guard `version`; agenterna rapporterar den installerade Guard-versionen eller `GUARD_VERSION_UNKNOWN`; build.py binder versionen. Agenter äldre än 3.2.0 (`minimumMutatingAgent`) är *inventory-only*: inga underhållserbjudanden, claim nekas med 403, inventering och Trivy fortsätter, Agent status visar Update required och Inventory only. Kompatibilitetsmatris i `docs/COMPATIBILITY.md` | – |
| H-10 | P0-B | KLAR (Linux enhetstestat; Windows Go testat, PS statiskt; native BLOCKED) | Linux: se etapp 4. Windows: execute-workern har ingen timeout och dödas aldrig, executor.lock hålls hela steget, aktiv körning observeras och slutförs inte, MSI-mutex räknas som aktivitet | Native-test |
| H-11 | P1 | KLAR (Linux testat i chroot; Windows implementerat, inte kört) | Linux: backup → markör → ersättning → verifiering, `--recover`/`--rollback`, en `previous`-kopia, markören är dynamisk spärr (UPGRADE_INCOMPLETE), rollback nekas till release före 3.3.0. Windows: `upgrade-transaction.json`, `previous-release`, `Maint-Windows -Operation RecoverUpgrade` och `-Operation Rollback` (varje fil mot tidigare godkänt manifest, policy får bara skilja i pin, båda kanaler lediga, samma transaktionsmarkör) | Native Windows-test, diskfullt |
| H-12 | P1 | KLAR (dokumenterat och verifierat mot koden; native BLOCKED) | `docs/SECURITY-MODEL.md`: exakta argument per pakethanterare (apt, dnf/dnf5, zypper, apk, Windows Update, WinGet), undantagsmekanism, förkontroller, allowlist `authorizedCommand`/`Invoke-WinGet`, namn kan inte tolkas som flagga | Native körning per distribution |
| H-13 | P1 | KLAR | `backup.mjs` `restore(..., {tokens})`: `--tokens=revoke\|keep` krävs. revoke ersätter alla agenttoken (`randomblob(32)`). keep behåller bara token som fortfarande finns i den nuvarande databasen för samma host och kanal, och nekas om den databasen saknas, så en återkallad token aktiveras aldrig igen. Planer pausas, väntande jobb avbryts, pågående blir unknown. Restore revideras i `security_audit`. Tester: revoke, keep med reconciliation, keep utan nuvarande databas | Drift-test i container (BLOCKED) |
| H-14 | P2 | KLAR | Reachability (imports, Dockerfile, build.py, .dockerignore, rutter, tester): security.mjs, agent-download.mjs, Python-agenten och bootstrap-stubbar togs bort i separat commit 10a | – |
| H-15 | P2 | KLAR (digest BLOCKED) | Alla innerHTML-sinks med agent- och användardata granskade: esc/e/escape/display används konsekvent, URL:er byggs med encodeURIComponent/URLSearchParams, CSV-export skyddar mot formler. CSP skärpt (`object-src 'none'`, `base-uri 'none'`, `form-action 'self'`, COOP), inga inline-skript. `npm audit --omit=dev`: 0 sårbarheter. Go-moduler har inga externa beroenden. Test `frontend-safety.test.mjs` | Digest-pinnade basbilder och govulncheck (BLOCKED: inget registry, ingen proxy.golang.org) |
| N-01 | P0-B | DELVIS (statiskt verifierat, ej native) | Agent-uniten behåller härdning; paketoperationer i transient executor-unit utan ProtectKernel*/ProtectControlGroups via `systemd-run` | Native: kärnuppdatering Debian/Ubuntu/Rocky (BLOCKED) |
| N-02 | P0-A | KLAR (Windows statiskt) | Båda OS: ingen serverkod körs utan verifiering mot nyckel som administratören etablerat. 3.3.0+-hostar kör bara lokala verktyg | Native Windows-test |
| N-03 | P0-B | KLAR (native BLOCKED) | Linux: se etapp 4. Windows: fel efter möjlig mutation → unknown + spärr; giltig workerdenial före mutation → action; ogiltigt resultat → unknown | Native |
| N-04 | P0-E | KLAR | Legacy-tester borttagna (Python-runnern finns inte längre; Go-agenten har egna pakethanterartester), Enterprise-tester borttagna, Home-behörigheter testas mot home-access.mjs, alla moduler testas i Docker och CI | – |
| N-05 | P0-C | KLAR | `schedule.mjs`: `late_report`, idempotens, host-/kanalbindning, händelse | – |
| N-06 | P1 | KLAR | `shared_strict.go` i tre kopior (guard, agents/go, agents/windows/go/job; `scripts/check-shared-sources.py`), Runner.ps1 `Test-PackageName` med samma regler, servern levererar KB-undantag med versaler | – |
| N-07 | P1 | KLAR | `docs/SECURITY-MODEL.md`: vad Guard garanterar (integritet, fönster, flaggor, form, Restricted-signatur, replay, frekvens) och inte garanterar (paketskript körs privilegierat, serverstyrda undantag är ingen säkerhetsgräns, lokal root, inventering är inte oberoende bevis) | – |
| N-08 | P0-C | KLAR (Windows PS statiskt) | Server: spärr och `deliveryDiagnostic`. Linux: etapp 4. Windows Go och Runner.ps1: 400/404/övriga 4xx arkiveras med diagnostik, 401/403 behålls, 408/429/5xx/nät backoff eller nästa körning, inventering fortsätter alltid | Native Windows-test |
| N-09 | P0-D | KLAR | README: "Docker och brandvägg" med DOCKER-USER-regler (`--ctorigdstport`), compose binder bara till loopback som standard | – |
| N-10 | P2 | KLAR | `schedule.mjs` `resolveWall`: saknad lokal tid flyttas framåt med glappet, dubblerad tid körs en gång; varning i UI (`dstNotice`). Test `dst.test.mjs` | – |
| N-11 | P2 | KLAR | `compose.secrets.yaml` med `_FILE`-hemligheter, varning vid start om lösenord ligger i miljövariabler, README | – |
| N-12 | P2 | KLAR | Enterprise-grenar i schedule.mjs borttagna (`scheduler({enterprise:true})` kastar), död TUF-, releaseProof- och versionIsNewer-kod i Linux-agenten, bootstrapTicket i home-login, legacy-proxytips i Transport.ps1, .dockerignore omskriven | Rapporteringen av äldre signingMode och TUF i agenterna finns kvar som rapportfält, men den styr inget |
| N-13 | P0-B | KLAR (statiskt, PS BLOCKED) | Runner.ps1: `mutationStarted` sparas före ändring; undantag efter → unknown + spärr; före → failed/action med kod. Go-vägen: workerfel → unknown + spärr | Native Windows-test |
| N-14 | P1 | KLAR (Go enhetstestat, PS statiskt) | Boot-identitet `bootid=<räknare>;tick=<upptid>`; ny boot bara om räknaren ändrats eller upptiden minskat; legacy-tider jämförs med två minuters marginal och aldrig som strängar | Native verifiering att `PrefetchParameters\BootId` finns på målversionerna (fallback är upptid) |
| N-15 | P2 | DELVIS | Compose `mem_limit`/`memswap_limit` (`PATCHPLAN_MEMORY_LIMIT`, standard 2g) och `cpus` (`PATCHPLAN_CPU_LIMIT`, standard 2). Trivy har redan timeout (270 s), en leasad kö och en storleksgräns på rapporten; PDF-rapporter är begränsade till 500 rader per avsnitt | Belastningstest under gränserna (BLOCKED: ingen Docker-daemon) |
| N-16 | P2 | DELVIS | Paket lagras utan komprimering (oberoende av zlib), test med två rena byggen ger identiska 16 filer (Go 1.24.7) | Digest-pinnade basbilder och Go 1.27 (BLOCKED: inget registry och ingen proxy.golang.org) |

## Ändrade filer (kumulativt)

| Fil | Etapp | Ändring |
|---|---|---|
| `schedule.mjs` | 1 | Kolumnerna `late_report` och `schedule_runner.local_hold` (idempotent ALTER). `report()`: unknown → late report. Release: attestation och färsk inventering efter jobbstart, i transaktion med händelselogg. Poll: `localHold` valideras, lagras och stoppar dispatch. Resultatlistan exponerar verifiering för running och `lateReport`. |
| `public/scheman.js` | 1 | Releasedialogen samlar attestation. Skanna/release även för running. Late report visas som bevis. |
| `scripts/schedule-claim.test.mjs` | 1 | Befintliga release-anrop har attestation. Release av running utan färsk inventering nekas. |
| `scripts/job-integrity.test.mjs` | 1 | Nytt: 4 tester (late report, bindning, attesterad release, lokal spärr). |
| `IMPLEMENTATION_STATUS.md` | 2 | Nytt |
| `guard/main.go` | 3 | Exakta json-taggar, `decode` via `strictDecode`, grammatik per kanal, underkommandon, `guardVersion` |
| `guard/shared_strict.go` | 3 | Nytt: strikt JSON och paketgrammatik (delas med agenten) |
| `guard/replay.go` | 3 | Nytt: replay med monoton gräns (ersätter `consumeDecision` i main.go) |
| `guard/release.go`, `guard/release_cli.go` | 3 | Nytt: verifiering av release och rotation |
| `guard/lock_linux.go`, `guard/lock_windows.go` | 3 | Nytt: exklusivt lås, kontroll av hårda länkar, öppning utan symlänkar |
| `guard/integrity.go` | 3 | Kommentaren rättad (H-14: påstod signerat manifest) |
| `guard/hardening_test.go` | 3 | Nytt: 11 tester |
| `agents/go/main.go` | 4 | Ny `work()`/`execute()`/`observe()`/`recoverState()`/`resume()`/`deliver()`; `httpError`; tolerant avkodning; Guard-version; allowlist (systemctl show, systemd-run fast argv, dpkg --audit, rpm -qa --quiet, apk info -e); `applyUpdates` statusregler; `--execute`, `--release-hold`, `--hold-status` |
| `agents/go/executor.go` | 4 | Nytt: executor, start via systemd-run/session, `runPackageManager`/`runBounded`, `failureState`, `packageStateConsistent`, `releaseHold` |
| `agents/go/jobstate.go` | 4 | Nytt: journalvalidering, hold, aktiv markör, executor-resultat, /proc/locks, pakethanterardetektering |
| `agents/go/shared_strict.go` | 4 | Kopia av guard-filen (identitet testas) |
| `agents/go/jobstate_test.go` | 4 | Nytt: 18 tester |
| `agents/go/patchplan-agent-go.service` | 4 | `TimeoutStartSec=1h` + motivering; härdning kvar |
| `agents/go/patchplan-agent-go.openrc` | 4 | `rc_cgroup_cleanup="no"` |
| `schedule.mjs` | 4 | Nya resultatkoder, `deliveryDiagnostic` |
| `package.json`, `package-lock.json`, `agents/go/main.go`, `agents/windows/Runner.ps1`, `packaging/build.py` | 5 | Versioner; build binder Guard-version i guard/main.go |
| `scripts/home-build.test.py`, `scripts/home-setup-isolated.test.py` | 5 | Läser release från package.json, kopierar guard/main.go |
| `scripts/home-setup-isolated.test.py` | 6a, 6d | Chroot: tilläggsmodulers bibliotek, ld.so.cache, stdlib från chroot-tolken, /bin/sh. Signerade fixture-byggen (ägar- och angriparnyckel), fixture-Guard med release-verify via bootstrap-verifieraren, fixture-runtime 3.2.0 med maintenance-check, `maint_suite` (offline repair/uninstall, manipulation, egen-nyckel-server, misslyckad och lyckad uppgradering, nedgradering), migreringskontroller |
| `tools/release-sign/` (go.mod, main.go, main_test.go) | 6b | Nytt: keygen/pubkey/sign/verify; signerar bara kanonisk, heltalsbaserad JSON utan dubbletter; vägrar keyId från annan nyckel; privat nyckel måste vara 0600 |
| `packaging/release_verify.py` | 6b, 6d | Nytt: RFC 8032-verifiering (inklusive kanoniskt S), strikt kanonisk JSON (identisk med Guard), manifest- och indexregler, privat staging med säkra föräldrar, säker platt ZIP-extraktion, felkoder som speglar Guard (32–37), CLI `verify`, läget `inspect` |
| `packaging/trust-linux.py` | 6b, 6d | Nytt: `/etc/patchplan-home-release-trust/release-keys.json`; bootstrap ersätter aldrig; rotate via Guard rotation-verify; add-local; verify-package |
| `guard/main.go`, `guard/release.go` | 6b | Trustkatalog skild från policykatalogen (`releaseTrustDir`); kanonisk JSON nekar decimaltal och exponenter |
| `guard/crosscheck_test.go` | 6b | Nytt: release med Pythons kanoniska kodning accepteras av Guard |
| `scripts/release-verify.test.py` | 6b | Nytt: RFC 8032-vektorer, OpenSSL- och Go-signaturer, attacker mot staging, ZIP och index |
| `agents/go/executor.go`, `agents/go/main.go`, `agents/go/jobstate_test.go` | 6c | `--maintenance-check [--lock-held]` (exit 0/3/4/5) + test |
| `packaging/build.py` | 6d | `release.json`/`release.sig` per ZIP, RELEASE-INDEX (+sig), RELEASE-STATUS, RELEASE-TRUST.txt, signering via env, nyckel utanför källträdet, självkontroll; launcher-mallar får nyckel och verifierare |
| `packaging/install-online-linux.py` | 6d | Omskriven: inbäddad nyckel + verifierare, `download`/`stage`, 3.3.0+-host → bara lokala kommandon, äldre host → verifierad migrering eller verifierad avinstallation, typad nyckel-ID-bekräftelse, `--verify-zip` |
| `packaging/maint-linux.py`, `packaging/patchplan-home-maint` | 6d | Nytt: lokalt underhållsverktyg och wrapper |
| `packaging/setup.sh` | 6d | Verifierar paketet före preflight, trust-bootstrap före install/upgrade/recover |
| `agents/linux/install.sh` | 6d | Installerar underhållsverktyget |
| `packaging/upgrade-linux.py` | 6d | Installerar underhållsverktyget; nya filer och kataloger tas bort vid rollback |
| `packaging/configure-guard-linux.py` | 6d | `runtime_version`, `recovery_phase` via `--maintenance-check` för runtime ≥ 3.2.0 (äldre: tidigare regler), validerar underhållsverktyget när manifestet listar det |
| `packaging/uninstall-linux.py` | 6d | `journal_gate`: offline, nekar bara vid möjlig mutation, behåller journal som `retained-<tid>-*.json`; tar bort underhållsverktyget |
| `packaging/preflight-linux.py` | 6d | Kräver de nya filerna |
| `home-packages.mjs`, `server.mjs`, `public/app.js` | 6d | Serverar signerat index, konsistenskontroll, `releaseTrust` (status, nyckel-ID, launcher-SHA256), GUI-text med jämförelse mot trust sheet och lokala kommandon |
| `scripts/home-download.test.mjs`, `scripts/home-package.test.mjs`, `scripts/home-online.test.py`, `scripts/home-build.test.py` | 6d | Signerade fixture-byggen, egen-nyckel-server, fel arkitektur, osignerad launcher vägrar, indexkonsistens, reproducerbart signerat bygge |
| `scripts/test-release-signer.mjs`, `scripts/test-release-key.mjs`, `scripts/release_fixture.py` | 6d | Nytt: endast testfixturer (engångsnycklar per körning) |
| `agents/windows/go/job/{job.go,journal.go,state.go,shared_strict.go,job_test.go,client.go}` | 7a | Omskriven motor (se H-04/H-07/H-10/N-08/N-14), strikt journal, hold/diagnostik/karantän, `MaintenanceCheck`, 12 tester |
| `agents/windows/go/runner_windows.go`, `main_windows.go` | 7a | Ingen timeout för execute, rapportworkerns HTTP-status, `executorActive` (executor.lock, `Global\\_MSIExecute`), exitkoder 10/11/12, `--maintenance-check` |
| `guard/shared_strict.go`, `agents/go/shared_strict.go`, `scripts/check-shared-sources.py` | 7a | Rubrik nämner tre kopior; kontrollskript |
| `schedule.mjs` | 7a | KB-undantag levereras med versaler |
| `agents/windows/Runner.ps1` | 7b | Se N-13/N-14/H-07/N-08/H-09/N-06; ny huvudflöde för journaler och spärr |
| `packaging/build.py` | 7b, 7c | Ingen hårdkodad Guard-version i Runner.ps1; Windows-extras och inbäddad PS-verifierare |
| `packaging/ReleaseVerify.ps1`, `packaging/Maint-Windows.ps1` | 7c, 7d | Nytt |
| `packaging/install-online-windows.ps1`, `packaging/Setup.ps1`, `packaging/Upgrade-Windows.ps1`, `packaging/Uninstall-Runner.ps1` | 7c | Verifiering, trust-bootstrap, installation av maint-filer, offline-avinstallation med evidens |
| `public/app.js`, `scripts/home-build.test.py` | 7c | Windows lokala kommandon; launcher-ordning och inbäddad nyckel |
| `network-boundary.mjs` (nytt), `server.mjs`, `home-https.mjs`, `Dockerfile`, `compose.yaml`, `compose.home-https.yaml`, `.env.example`, `README.md`, `scripts/network-boundary.test.mjs` (nytt) | 8 | Se H-02/N-09 |
| `home-login.mjs`, `server.mjs`, `scripts/login-limits.test.mjs` (nytt) | 9a | Se H-08 |
| `packaging/upgrade-linux.py` (omskriven), `packaging/maint-linux.py`, `packaging/configure-guard-linux.py`, `agents/linux/install.sh`, `agents/go/main.go`, `agents/go/jobstate_test.go`, `packaging/Upgrade-Windows.ps1`, `packaging/Maint-Windows.ps1`, `scripts/home-setup-isolated.test.py` | 9b | Se H-11 |
| `backup.mjs`, `scripts/schedule-claim.test.mjs` | 9c | Se H-13 |
| `schedule.mjs`, `public/scheman.js`, `scripts/dst.test.mjs` (nytt) | 9d | Se N-10 |
| `compose.secrets.yaml` (nytt), `server.mjs`, `README.md` | 9e | Se N-11 |
| `compose.yaml` | 9f | Se N-15 |
| `packaging/build.py`, `scripts/reproducible-build.test.py` (nytt) | 9g | Se N-16 |
| Borttagna: `security.mjs`, `agent-download.mjs`, `agents/linux/patchplan-runner.py`, `agents/linux/patchplan_inventory.py`, `agents/linux/Get-PatchplanAgent.sh`, `agents/windows/Get-PatchplanAgent.ps1`, `scripts/linux-package-managers.test.py`. Ändrade: `schedule.mjs`, `home-login.mjs`, `agents/go/main.go`, `agents/go/main_test.go`, `agents/windows/Transport.ps1`, `scripts/schedule-claim.test.mjs`, `scripts/server-lock.test.mjs`, `scripts/network-boundary.test.mjs`, `scripts/windows-journal.test.ps1` | 10a | Se H-14/N-12 |
| `packaging/Windows-Deployment.ps1`, `scripts/home-windows-lifecycle.test.ps1` | 10b | Se H-04 |
| `Dockerfile`, `.dockerignore`, `.gitignore`, `.github/workflows/ci.yml` (nytt), `scripts/release-gate.py` (nytt), `scripts/release-gate.test.py` (nytt), `scripts/check-ps-structure.py` (nytt, f.d. psbrace.py), `scripts/release-verify.test.py` | 11 | Se H-03/N-04 |
| `public/app.js`, `server.mjs`, `home-access.mjs`, `home-https.mjs`, `worker/index.js`, `scripts/home-https.test.mjs`, `scripts/frontend-safety.test.mjs` (nytt) | 12a | Se H-15/N-12 |
| `integration-export.mjs`, `scripts/integrations.test.mjs` | 12b | Se N-12 |
| `reports.mjs` | 12c | Se N-12 |
| `docs/SECURITY-MODEL.md` (nytt), `docs/COMPATIBILITY.md` (nytt), `IMPLEMENTATION_STATUS.md` | 12d | Se H-09/H-12/N-07 |
| `README.md`, `CHANGELOG.md` | 13a | Dokumentation |
| `public/*.js`, `public/*.html` (cachetaggar), `compose.yaml`, `scripts/frontend-safety.test.mjs` | 13b | Versioner |
| `schedule.mjs`, `public/app.js`, `scripts/schedule-claim.test.mjs`, `docs/COMPATIBILITY.md`, `README.md`, `CHANGELOG.md` | 13c | Se H-09 |
| `backup.mjs`, `scripts/schedule-claim.test.mjs`, `README.md`, `docs/COMPATIBILITY.md` | 13d | Se H-13 |
| `packaging/upgrade-linux.py`, `scripts/home-setup-isolated.test.py` | 14a | Se H-11 |
| `packaging/Maint-Windows.ps1`, `README.md`, `MIGRATION-ROLLBACK.md` (nytt), `TEST-MATRIX.md` (nytt) | 14b | Se H-11 |
| `IMPLEMENTATION-REPORT.md` (nytt) | 14c | Leverans |

## Genomförda tester

| Datum | Kommando | Resultat | Typ |
|---|---|---|---|
| 2026-12-19 | `sha256sum` på källa och överlämning | Match | Verifiering |
| 2026-12-19 | `PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs` (efter etapp 1) | 108/108 pass i befintliga sviter + 4/4 i `job-integrity.test.mjs` | Enhet/integration in-process (mock-DB i minnet) |
| 2026-12-19 | `cd guard && go vet ./... && GOOS=windows go vet ./... && go test -count=1 -v ./...` (Go 1.24.7) | 14/14 pass (3 befintliga + 11 nya); Windows-testbinären kompilerar | Enhet på Linux. Windows-delen (lås och ACL) bara korskompilerad. |
| 2026-12-19 | `cd agents/go && GOTOOLCHAIN=local go test -count=1 -modfile=alt.mod ./...` (Go 1.24.7, avviker från 1.27) | Pass: 18 befintliga + 18 nya (jobstate_test.go). Bland annat /proc/locks-detektering av flock och POSIX-lås, WaitDelay med frikopplat barn, signal → unknown | Enhet med fejkad server (httptest TLS) och stubbad executor/pakethanterare. Ingen riktig apt/dnf/systemd. |
| 2026-12-19 | `PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs` (efter etapp 5) | 113/113 | In-process |
| 2026-12-19 | `python3 -I scripts/<namn>.test.py` (efter etapp 5) | home-build PASS, home-enrollment OK, home-online OK, linux-package-managers OK (legacy, se N-04), local-guard-policy OK; home-setup-isolated kräver `unshare -Ur` och är miljöblockerat (chroot saknar libz för Python) | Mock |

| 2026-12-19 | `unshare -Ur python3 -I scripts/home-setup-isolated.test.py` (efter 6a) | PASS, 3 avsnitt (tidigare miljöblockerat) | Chroot i användarnamnrymd med fixture-enrollment, -agent och -Guard |
| 2026-12-19 | `python3 -I scripts/release-verify.test.py` | PASS: RFC 8032 TEST 1–3 och SHA(abc), OpenSSL 3.0.13- och Go-signaturer, 20+ attackfall | Enhet/korsimplementation |
| 2026-12-19 | `cd tools/release-sign && go test ./...`; `cd guard && go test ./...` | Pass (2 resp. 15 tester inklusive Python→Guard-paritet) | Enhet |
| 2026-12-19 | Full regression efter 6d: guard vet (linux+windows) + test, release-sign, agents/go vet + test (`alt.mod`), agents/windows/go, `node --test scripts/*.test.mjs`, Python-sviterna | Allt pass. Node 113/113. Python: home-build, home-online (10), home-enrollment, local-guard-policy, linux-package-managers, release-verify | Enhet/integration |
| 2026-12-19 | `unshare -Ur python3 -I scripts/home-setup-isolated.test.py` (efter 6d), med och utan `PATCHPLAN_HOME_PREVIOUS_ZIP=…/patchplan-home-3.2.3.zip` | PASS: 5 resp. 7 avsnitt, inklusive migrering 3.1.11→3.2.0 med rollback, offline repair/uninstall och signerad uppgradering 3.2.0→3.2.1 | Chroot; Guard och runtime är fixtures, inga riktiga pakethanterare eller systemd |

| 2026-12-19 | `cd agents/windows/go && go test ./... && GOOS=windows go vet ./... && GOOS=windows go build .` | Pass, 12 tester i job-paketet; Windows-binären byggs | Enhet (plattformsoberoende motor); Windows-adaptern bara korskompilerad |
| 2026-12-19 | `python3 /home/claude/work/psbrace.py` (grov parentes-/klammerkontroll av alla .ps1) | OK för alla filer, även baseline | Endast syntaxheuristik. PowerShell saknas och är BLOCKED. |
| 2026-12-19 | Regression efter etapp 7: node 113/113, home-build, home-online, home-enrollment, local-guard-policy, check-shared-sources, check-git-files | Pass | Enhet/integration |

| 2026-12-19 | `node --test scripts/*.test.mjs` efter etapp 9 | 125/125 | Enhet/integration (nya: network-boundary 6, login-limits 4, dst 1, restore-revoke 1) |
| 2026-12-19 | `unshare -Ur python3 -I scripts/home-setup-isolated.test.py`, med och utan 3.2.3-baseline | PASS, 6 resp. 8 avsnitt (nytt: rollback, krasch under uppgradering) | Chroot |
| 2026-12-19 | `python3 -I scripts/reproducible-build.test.py` | PASS: 16 identiska filer (Go 1.24.7, alt.mod) | Två rena byggen |
| 2026-12-19 | `docker compose -f compose.yaml [-f compose.home-https.yaml\|-f compose.secrets.yaml] config` | Renderas korrekt | Endast konfigurationskontroll, ingen daemon |

| 2026-12-19 | Efter etapp 10–11: node 120/120 (4 legacy-/Enterprise-tester borttagna, en Home-test tillagd), agents/go test, release-gate.test (PASS), chroot (PASS), Docker-stegens innehåll simulerat lokalt (node 120/120 och Python-sviterna PASS i kopior filtrerade som byggkontexten) | Pass | `docker build` och CI är BLOCKED (ingen daemon, ingen runner) |
| 2026-12-19 | Efter etapp 12: `PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs` | 124/124 pass (nya: frontend-safety 4, integrations +1) | In-process |
| 2026-12-19 | `npm audit --omit=dev --json` | 0 sårbarheter (7 prod-beroenden) | Mot npm-registret |
| 2026-12-19 | `go install golang.org/x/vuln/cmd/govulncheck` | BLOCKED: proxy.golang.org går inte att nå | – |
| 2026-12-19 | Efter etapp 13, full regression: node 126/126; Go guard, tools/release-sign, agents/windows/go (job) ok och Windows-korskompilering ok, agents/go (alt.mod, `GOTOOLCHAIN=local`) test och vet ok; Python release-verify, release-gate, home-build, home-online, home-enrollment, local-guard-policy och reproducible-build PASS; check-shared-sources, check-ps-structure (21 filer) och check-git-files PASS; chroot PASS (6 avsnitt utan, 8 med 3.2.3-baseline); `docker compose config` för bas, https och secrets OK | Pass | Native, Docker-build och CI BLOCKED |
| 2026-12-19 | Efter 14a: chroot med och utan 3.2.3-baseline | PASS (8 resp. 6 avsnitt; nytt: ingen rollback till före 3.3.0) | Chroot |
| 2026-12-19 | `check-ps-structure.py` efter 14b | PASS (21 filer) | Endast struktur; Windows-rollback inte körd (BLOCKED) |

## Tekniska beslut

| # | Beslut | Motivering |
|---|---|---|
| T1 | Ett sent resultat för `unknown` lagras i `late_report` och svaret blir `{ok:true,late:true}`. Det ändrar aldrig status. | Spec C. Agenten kan kvittera journalen och servern behåller spärren. API 1 är oförändrat eftersom nya fält är additiva. |
| T2 | Release kräver `attestation:{noActiveMutation:true,packageStateChecked:true,note(10–500 tecken)}` och inventering mottagen efter `max(started,finished)`. | Inventering kommer från tokenen och är inte oberoende bevis. Administratörens lokala kontroll dokumenteras och auditloggas: HTTP-audit i `home-access` plus händelse i `host_agent_event`. |
| T3 | `localHold` i poll är rådgivande. Servern stoppar ändringsjobb men har inget kommando som häver hostens spärr. | Spec C: lokal spärr hävs endast lokalt. En stulen token kan visserligen rapportera `null`, men den faktiska spärren ligger på hosten. |
| T4 | Signatur: `release.json` (kanonisk JSON, sorterade nycklar, `(',',':')`, ASCII) i varje ZIP listar alla filer med namn, storlek och SHA256 samt produkt, edition, plattform, arkitektur och version. `release.sig` är en Ed25519-signatur över exakta bytes. `RELEASE-INDEX.json` och `.sig` signerar ZIP:ar och launchers. Befintligt `manifest.json` (v1) behålls som installationspin. | Minimerar ändringar i installationslogiken och täcker samtidigt alla bytes. |
| T5 | Signering sker med `tools/release-sign` (PKCS#8 PEM, `release-sign keygen` eller `openssl genpkey -algorithm ed25519`). build.py signerar bara om `PATCHPLAN_RELEASE_KEY` (sökväg utanför källträdet), `PATCHPLAN_RELEASE_PUBKEY` (pinnad publik nyckel) och `PATCHPLAN_RELEASE_SIGN_TOOL` alla är satta. Varje signatur kontrolleras med Python-verifieraren innan den skrivs. Annars blir bygget UNSIGNED-DEVELOPMENT. Docker-bygget av servern ska använda förbyggda, signerade paket från releasebyggaren (E), inte en nyckel i bygget. | Privat nyckel hamnar aldrig i repo, image eller paket. En fel nyckel eller trasig signerare stoppar bygget. |
| T6 | Installerad verifierare: Guard `release-verify`, `rotation-verify`, `trust-show`, `version`. Trust store: `/etc/patchplan-home-release-trust/release-keys.json` (Windows `C:\\Program Files\\Patchplan Home Release Trust`), skild från Guard-policyn eftersom Inventory-hostar saknar policy. Bootstrap: launchern bäddar in den publika nyckeln och Python-verifieraren, så launcherns SHA-256 är det enda förtroendebeslutet. Administratören jämför den med RELEASE-TRUST.txt från en kanal servern inte styr och bekräftar nyckel-ID genom att skriva det. Windows-launchern får en PS-verifierare (Windows-etappen). | Servern distribuerar men etablerar inte förtroende. Python och PS 5.1 saknar Ed25519 i standardbiblioteket. Att bädda in nyckeln gör att admin bara behöver jämföra ett värde. |
| T7 | Executor på systemd: agenten startar paketoperationen som en transient unit via `systemd-run --unit=patchplan-home-exec-<jobb-id> --wait`, utan `ProtectKernel*`. Agenten skickar bara sökvägen till en lokal, root-ägd journal som executorn validerar om, med Guard. Processidentitet följs via unitens cgroup, som omfattar även frikopplade barn, och inte via PID. På OpenRC körs executorn i processen med ärvd flock-fd plus kontroll av pakethanterarlås. | Spec B: separat privilegierad executor, ingen godtycklig argv. Cgroup löser frikopplade barn och PID-återanvändning. |
| T8 | Timeout efter start dödar aldrig pakethanteraren. Den ger rapporten `unknown` och en beständig lokal spärr. Deadline kontrolleras bara före start. systemd: `TimeoutStartSec=infinity`, `KillMode=process` för agentunit. | Spec B. |
| T9 | Gemensam källfil för strikt JSON och paketgrammatik kopieras byte-identiskt till `guard/` och `agents/go/`. CI jämför filerna. | Separata Go-moduler utan beroenden. |
| T10 | Replay: markörer `u-<deadline>-<id>` under flock. Gränsen (`floor.json`) höjs monotont till högsta deadline bland rensade markörer (deadline < nu−48 h). Jobb med deadline ≤ gräns nekas. | Spec P1 H-06: gamla jobb blir aldrig giltiga igen. Gränsen bygger bara på verkligt antagna deadlines, så en klocka som tillfälligt gått för långt fram kan inte stänga ute nya jobb för gott. |
| T11 (planerat) | Restore kräver uttryckligt `--tokens=revoke|keep`. Sessioner ligger i minnet och försvinner vid den omstart som restore kräver. | Spec H-13. Undviker att återkallade tokens återaktiveras. |

| T12 | Agenten skickar alltid `reserveJob:true`, men gör inte claim när den är spärrad, när en executor är aktiv eller när ett resultat inte levererats. | `reserveJob:false` skulle få en 3.2.3-server att starta jobbet direkt utan reservation. 3.3.0-servern erbjuder inga jobb när en spärr rapporteras. Äldre servrar erbjuder om tills fönstret stänger. |
| T13 | Aktivitet = executor.lock i /proc/locks ELLER executor-unit aktiv ELLER pakethanterarlås/-process ELLER executor startad < 90 s sedan. Ingenting förvärvas vid probe. | Spec B: processgrupp räcker inte, PID-återanvändning. Ett lås som förvärvas vid probe skulle kunna störa en pakethanterare. |
| T14 | En omstart som misslyckas ger `failed`. Omstart som inte observerats inom 10 min ger `unknown` men ingen lokal spärr. | En omstart ändrar inte paketstatus. Serverns `unknown` blockerar hosten tills verifiering. |
| T16 | setup.sh verifierar sitt eget paket (lokal trust store, annars launcherns nyckel via `PATCHPLAN_HOME_TRUST_KEY`) före preflight och all övrig paketkod. | Andra, oberoende kontrollen. Den skyddar inte mot en manipulerad setup.sh, och det är därför launchern eller maint-verktyget verifierar först med kod utanför paketet. |
| T17 | Bootstrap av trust store ersätter aldrig en befintlig store. Ny nyckel bara via signerad rotation (Guard) eller `add-local` med typad bekräftelse. | Spec A: ingen blind TOFU och ingen tyst nyckelbyte. |
| T18 | Uppgradering på 3.3.0+: maint laddar ner index och ZIP som data, verifierar indexet med lokala nycklar och paketet med installerad Guard och kör sedan det verifierade paketets setup.sh `--upgrade`. | Bara verifierad kod körs. Guard är slutlig instans. |
| T19 | Avinstallation och reparation stoppas bara av möjlig pågående mutation (runtime `--maintenance-check`). En inaktiv journal döps om till `retained-<tid>-pending.json` vid avinstallation, och en spärr ligger kvar och gäller även en senare ominstallation. | H-05 offline, H-04, bevis bevaras. Runtime före 3.2.0 får aldrig okända flaggor, eftersom en okänd flagga kan starta en vanlig agentcykel. |
| T20 | `--confirm WORD` ersätter den typade bekräftelsen för icke-interaktiv root-användning. | Samma uttryckliga lokala samtycke, och det går att automatisera och testa. |
| T21 | Testsignering med engångsnycklar: Node-fixture (`test-release-signer.mjs`), ren Python-fixture (`release_fixture.py`, kontrollerad mot RFC 8032 TEST 1). Korskontroller mot Go och OpenSSL i release-verify.test.py. | Inga nycklar i repot. Node-tester kräver inte Go. |
| T22 | Windows: execute-workern (PowerShell) håller `executor.lock` exklusivt hela steget. Go-motorn och maint-verktyget testar låset med en öppning med delningsläge 0, där delningsfel betyder aktiv. `Global\\_MSIExecute` räknas som aktivitet. Efter start finns 90 s respit innan låset krävs. | Motsvarar Linux T13. Ingen PID-hantering behövs och ingenting dödas. |
| T23 | Windows `--run-job` får exitkoderna 10 (spärr), 11 (aktiv) och 12 (olevererad). Runner fortsätter då med inventering och ignorerar erbjudanden. | En väntande journal blockerade tidigare all inventering. |
| T24 | Boot-identitet på Windows: `PrefetchParameters\\BootId` plus monotont `TickCount64`, med `LocalDateTime − LastBootUpTime` som reserv. | N-14: strängjämförelse av LastBootUpTime kan ge falskt verified. Den monotona upptiden kan inte minska utan omstart. |
| T25 | Windows-avinstallation flyttar journaler, spärr och avvisade resultat till `Patchplan Home Guard\\retained-<kanal>-<tid>` innan agentkatalogen tas bort. | Agentkatalogen raderas helt på Windows. Guard-katalogen behålls. En spärr gäller därför inte en ny installation på Windows, men servern håller jobbet `unknown` tills administratören släpper det med färsk inventering. |
| T26 | PS-verifieraren återkodar inte JSON. Signaturen autentiserar exakta bytes, och signeraren vägrar icke-kanonisk JSON. | PS 5.1 saknar kanonisk JSON-kodare. Fältvalideringen är ändå strikt. |
| T27 | Backend-transport väljs uttryckligen (`PATCHPLAN_BACKEND_TRANSPORT`). Standard i compose är `loopback-proxy`, där containerns gateway (från /proc/net/route) är betrodd proxy. Utan val och utan TLS startar servern inte. | Spec D: ingen tyst klartextfallback. En befintlig installation med HTTP-backend måste välja driftform vid uppgradering. Det står i MIGRATION. |
| T28 | I HTTP-lägena får bara konfigurerade proxyadresser ansluta (403 för andra). Hälsokontrollen tillåts från loopback inuti containern. | Acceptanskravet att direkt åtkomst från obehörig LAN-värd ska nekas, även om porten av misstag publiceras på LAN. |
| T29 | Uppgraderingsmarkören ligger i agentens tillståndskatalog, och agenten tolkar den som en dynamisk spärr. Den föregående releasen sparas som en enda säkerhetskopia (`previous`). | H-11: efter strömavbrott kan filerna vara blandade. Ingen jobbkörning förrän återställningen är klar. Endast lokalt verifierade versioner kan återställas. |
| T30 | ZIP-poster lagras okomprimerade. | N-16: byte för byte oberoende av zlib-versionen. Kostnaden är större nedladdningar, ungefär 2× för agentpaketen. |
| T31 | Release gate med två nivåer. `--scope signing` (signaturer, index, filer, inbäddad nyckel) körs i Docker för förbyggda paket. Fullständig release kräver dessutom digest-pinnade FROM-rader och native-evidens (`windows-native.json`, `linux-native.json`). | Spec: ingen releasegodkänd märkning utan P0- och native-krav. Staging-images ska kunna byggas utan att godkännas. |
| T32 | Enterprise-grenarna i schedule.mjs togs bort och ersattes av ett hårt fel för `enterprise:true`. | N-12: Home har ingen Enterprise-väg. Ett tydligt fel är bättre än tysta döda grenar. |
| T33 | Integrationsnyckeln `signing` ignoreras i stället för att avvisas. | Tabellen fanns aldrig i Home, så i 3.2.3 fick nyckeln exporten att fallera tyst. Att ignorera den bevarar befintliga policyfiler utan att införa en funktion. |
| T34 (ersatt av T42 i K-04) | Schemaläggarens 12-timmarsgräns (`ExecutionTimeLimit`) i Windows behålls. | Att ändra den kräver native verifiering. Om gränsen nås avslutar Windows uppgiftsprocessen. Journal schema 2 (`mutationStarted`) och executor.lock ger då `OUTCOME_UNKNOWN` och en spärr, inte en tyst release. Redovisas som risk R-W1. |
| T35 | Lägsta agentversion för underhållsjobb är 3.2.0. Äldre agenter (2.2.0–3.1.x) får fortsätta med poll, inventering och Trivy, men de får inga erbjudanden och deras claim nekas. | Spec H-09: äldre agenter får inte kringgå nya säkerhetskrav, och inventering ska tillåtas där det är säkert. Följden är att planerade jobb väntar tills värden har uppgraderats lokalt. API 1 behålls. |
| T36 | Restore `keep` jämför varje snapshot-token med den nuvarande databasen och nekas utan den. | Spec H-13: en restore får inte återaktivera återkallade token. Om historik saknas krävs revoke, som ger säker återregistrering. |
| T37 | Rollback (båda OS) nekas när den sparade releasen saknar det lokala underhållsverktyget, alltså en release från före 3.3.0. | Spec A: rollback bara till lokalt verifierad tidigare version. En 3.1.x-release har ingen signatur, och att återgå till den skulle ta bort den lokala verifieringen. Ominstallation är den säkra vägen. |
| T15 | Spärren hävs bara med `patchplan-agent --release-hold <KOD> [--package-state-repaired]` som root. Kommandot vägrar om executor/unit/pakethanterare är aktiv och kräver ren `dpkg --audit`/`rpm -qa`/`apk info` eller uttryckligt `--package-state-repaired`. | Spec C: lokal auktoriserad åtgärd efter process- och paketkontroll. Root ligger utanför skyddsgränsen, så flaggan dokumenterar ett medvetet val. |

## Pågående

- Inget halvfärdigt i arbetsträdet.

## Nästa steg (ordning)

1. Leverans: `patchplan-home-3.3.0-dev-crossreview-final-EJ-RELEASEGODKAND.zip` (Git-ready, med historik, utan node_modules, alt.mod, nycklar och databaser) och SHA256SUMS. Märkt EJ RELEASEGODKÄND.
2. Hos ägaren (BLOCKED här): `docker build` med alla teststeg, CI (Linux och Windows), native-matrisen, digest-pinning, Go 1.27.5, signering med ägarens nyckel, ett release-bygge med `buildx --provenance=mode=min --metadata-file`, Trivy-skanning av manifestdigesten och `release-gate.py` med evidens i schema v2.
3. Ingen publicering och ingen ny baseline utan ägarens godkännande.

## Kvarvarande risker och blockerare

| Blockerare | Påverkan | Hantering |
|---|---|---|
| Ingen Windows, och PowerShell 7 för Linux fick inte installeras (säkerhetsspärr i sessionen) | Runner.ps1 och installers kan inte köras | Redovisas som BLOCKED. Kräver native Windows-jobb i CI. |
| Ingen systemd som PID 1, inga riktiga distributioner | N-01, kärnuppdatering och executor kan inte verifieras native | BLOCKED. Testerna görs med stubbad executor-aktivitet och fejkad server. Det är inte verifierat att `systemd-run` fungerar från den härdade agent-uniten (D-Bus till PID 1 förväntas fungera, men måste testas native). |
| Kvarvarande designrisk | Om en postinst startar en daemon direkt, utan systemctl, kan den ligga kvar i executor-unitens cgroup. Med KillMode=process dödas den inte. | Påverkar inte spärrlogiken, eftersom aktivitet mäts med lås och pakethanterarprocesser och inte med cgroup-innehåll. |
| Go 1.27 kan inte hämtas (proxy.golang.org nåbar inte) | Linux-agenten testas med Go 1.24 via `alt.mod` | Redovisas som avvikelse. Ny Go-kod skrivs så att den bygger med 1.24. |
| Ingen Docker-daemon eller registry | Docker-build, image-skanning och digest-pinning kan inte göras | BLOCKED. Digests måste fyllas i av releasebyggaren. |
| Ingen produktionsnyckel (avsiktligt) | Ingen artefakt kan bli releasegodkänd | Endast fixture-nycklar i tester. |
| Launcherns förtroende vilar på att administratören faktiskt jämför SHA-256 med trust sheet | En administratör som kör ett servergenererat kommando utan att jämföra litar på servern | GUI och launcher säger det uttryckligen, och nyckel-ID måste skrivas in. 3.3.0+-hostar kör aldrig serverkod (lokalt verktyg). Restrisk dokumenteras i MIGRATION. |
| Windows-ändringarna (Runner.ps1, ReleaseVerify.ps1, Maint-Windows.ps1, Setup/Upgrade/Uninstall, launcher) är bara statiskt granskade | Syntax- eller semantikfel i PowerShell kan finnas kvar | BLOCKED. Kräver Windows-jobb i CI med PSScriptAnalyzer, Pester och end-to-end på Windows 10/11 och Server 2019/2022 innan releasegodkännande. |
| Chroot-testet använder fixture-Guard och fixture-runtime | Guards release-verify och agentens maintenance-check testas där bara via emulering | De riktiga implementationerna testas i Go-enhetstester (inklusive paritet Python↔Guard). Native end-to-end är BLOCKED. |
| R-W1 (åtgärdad i K-04): tidigare 12 timmars `ExecutionTimeLimit` i Windows | Uppgifterna har nu PT0S och IgnoreNew (T42), och befintliga uppgifter normaliseras | Native verifiering på Windows är fortfarande BLOCKED (TEST-MATRIX A25). |
| Byggkedjan är bara simulerad (K-10, K-11, §6) | Ett verkligt Docker-bygge kan avslöja skillnader som simuleringen inte ser (apt-get, Go-bygget, slutstegets RUN, externa imagear) | BLOCKED. Simuleringen redovisas aldrig som Docker-bygge. Första riktiga bygget görs av releasebyggaren och CI. |
| K-13: buildx-metadatans fältplacering är inte verifierad mot ett riktigt bygge | Gaten kan neka ett korrekt bygge | Fail closed. Kontrollen justeras och granskas vid första riktiga release-bygget; den får inte tas bort. |
| Ingen govulncheck (proxy.golang.org går inte att nå) | Go-stdlib-sårbarheter i Go 1.27.5 är inte skannade här | Go-modulerna saknar externa beroenden. Releasebyggaren kör govulncheck i CI. |
