# Patchplan Home 3.3.0 – Security & Reliability: implementationsrapport

> **Kompletterad efter korsgranskningen:** CROSSREVIEW-RESPONSE.md redovisar K-01–K-09. R-05 (Windows 12-timmarsgräns) åtgärdades i K-04, R-06 (Trivy-rapportens storlek) i K-07 och R-08 (användarnamn i inloggningsloggar) i K-08. Releasegatens kommandon och evidenskrav finns i docs/RELEASE-ACCEPTANCE.md. Allt övrigt nedan gäller leveransen före korsgranskningen.

**Status: UTVECKLINGSKANDIDAT – EJ RELEASEGODKÄND.** Alla P0-, P1- och P2-krav är implementerade i kod och regressionstestade där det går i arbetsmiljön. Följande saknas och blockerar release:

- native-matrisen (Debian, Ubuntu, Rocky, Fedora, Alpine, openSUSE, Windows 11, Windows Server 2022 och 2025)
- PowerShell-körning
- Docker-bygget med image-skanning
- CI
- digest-pinnade basbilder och Go 1.27.5
- signering med ägarens nyckel

Release gaten (`scripts/release-gate.py --scope release`) nekar därför leveransen, och det är avsiktligt.

Endast Patchplan Home Edition. Ingen Enterprise-kod eller infrastruktur har införts. Enterprise-rester har tagits bort efter reachability-kontroll.

## 1. Underlag och spårbarhet

| Post | Värde |
|---|---|
| Källa | `source/patchplan-home-3.2.3.zip`, SHA256 `5e1ea256ae025b4fd272b9ea52a722ad503bda9cf4bc6e49b8314e63ee38b715`, verifierad före arbetet. Alla poster i överlämningens `SHA256SUMS` stämde. |
| Styrande | `IMPLEMENTATION.md`. Rapporterna (`Claude-review.docx`, `ChatGPT-review.docx`) är evidens, och specifikationen gäller vid konflikt (till exempel prioriteten för H-06, som är P1 enligt specifikationen). |
| Baseline | Commit `c1f6f6a` = oförändrad 3.2.3 |
| Arbete | Logiska commits på `main`, listade med `git log --oneline c1f6f6a..HEAD`. Jämfört med baseline är 127 filer berörda: 46 nya, 74 ändrade och 7 borttagna. Fullständig diff: `git diff c1f6f6a HEAD`. |
| Versioner | Server 3.3.0, paketrelease 3.2.0, Linux- och Windows-agent 3.2.0, Guard 3.2.0, agent-API 1 |
| Löpande status | `IMPLEMENTATION_STATUS.md` (etapper, ändrade filer, testlogg, tekniska beslut T1–T36, risker) |
| Testbevis | `TEST-MATRIX.md` |
| Drift | `MIGRATION-ROLLBACK.md`, `docs/SECURITY-MODEL.md`, `docs/COMPATIBILITY.md`, `README.md`, `CHANGELOG.md` |

## 2. Status per fynd (31 ID)

Statusvärdena betyder:

- **KLAR**: implementerat och regressionstestat här.
- **KLAR (native BLOCKED)**: koden är klar och testad på enhets-, integrations- eller chroot-nivå, men specifikationens native-acceptans saknas.
- **DELVIS**: en del av kravet kan inte uppfyllas i miljön.

Radnummer avser HEAD i leveransen.

### P0-A Förtroendekedja och lokalt underhåll

**H-01 – Hash från samma server bevisar inte ursprung.** Status: KLAR för Linux. Windows-delen är implementerad men inte körd, och native är BLOCKED.

- *Ändring:*
  - Releasesignering med Ed25519 över ett kanoniskt manifest (`release.json`, schema `patchplan-home-release-v2`). Manifestet anger produkt, edition, plattform, arkitektur, version samt namn, storlek och SHA-256 per fil.
  - Signerat releaseindex och ett trust-blad som publiceras utanför servern.
  - Launchern bär den publika nyckeln och verifieraren, så launcherns SHA-256 är det enda förtroendebeslutet.
  - Paketets `setup.sh` och `Setup.ps1` verifierar en gång till, oberoende av launchern.
  - Lokal trust store med bootstrap som aldrig ersätter en befintlig store, rotation som Guard verifierar och `add-local`.
  - Ingen osignerad fallback; ett `UNSIGNED-DEVELOPMENT`-bygge kan inte installeras.
- *Filer:*
  - Signering och bygge: `tools/release-sign/main.go`, `packaging/build.py:15` (`signer`), `packaging/release_verify.py:240` (`verify_release_dir`) och `:290` (`extract_zip`), `packaging/trust-linux.py`.
  - Launchers och installation: `packaging/install-online-linux.py`, `packaging/install-online-windows.ps1:150`, `packaging/ReleaseVerify.ps1:179`, `packaging/setup.sh`, `packaging/Setup.ps1`.
  - Guard och server: `guard/release.go`, `guard/release_cli.go`, `home-packages.mjs`.
- *Test:* TEST-MATRIX A2, A7, A9, A10, A17. Bland annat att en server med egen nyckel och egna korrekta hashar nekas före exekvering.
- *Kvar:* Windows-verifieraren är inte körd. Produktionsnyckeln saknas, avsiktligt.

**H-05 – Lokala underhållsverktyg ska fungera utan server.** Status: KLAR för Linux. Windows är implementerat men inte kört, och native är BLOCKED.

- *Ändring:*
  - `patchplan-home-maint` (Linux) och `Maint-Windows.ps1` med status, repair, upgrade, rollback, verify, uninstall, hold-status, release-hold och trust. Repair, avinstallation och spärrar fungerar offline utan token och hämtar aldrig kod.
  - Avinstallationen nekar under en möjlig mutation och sparar evidensen.
  - GUI:t visar lokala kommandon för befintliga värdar, och launchern hänvisar 3.3.0-värdar till det lokala verktyget.
- *Filer:* `packaging/maint-linux.py` (`cmd_repair` :185, `cmd_uninstall` :230), `packaging/patchplan-home-maint`, `packaging/uninstall-linux.py:69`, `packaging/Maint-Windows.ps1`, `packaging/Uninstall-Runner.ps1`, `public/app.js:1107`.
- *Test:* A17, nämligen offline repair, manipulerade maint-filer och offline-avinstallation som nekar under mutation.
- *Kvar:* Native Windows.

**N-02 – Serverlevererat underhåll bryter förtroendegränsen.** Status: KLAR för Linux; Windows är implementerat, och native är BLOCKED.

- *Ändring:* Ingen kod från servern körs utan verifiering mot en nyckel som administratören har etablerat. Agent-update, agent-check, go-stage och runner-download returnerar 410. Migreringen från 3.2.3 går via den verifierande launchern, aldrig via den gamla.
- *Filer:* `schedule.mjs` (410-svaren), `server.mjs`, `packaging/install-online-*`.
- *Test:* A17, A18, `schedule-claim`.
- *Kvar:* Native Windows.

### P0-B Paketexekvering och systemd

**N-01 – Systemd-sandlådan kan blockera kärnuppdateringar.** Status: DELVIS. Ändringen är statiskt verifierad; native är BLOCKED.

- *Ändring:* Agent-uniten behåller sin härdning. Paketoperationer körs i en egen transient executor-unit (`systemd-run`) utan `ProtectKernelModules`, `ProtectKernelTunables` och `ProtectControlGroups`, och tar bara strukturerade, lokalt validerade jobb. Inventory-profilen höjs inte.
- *Filer:* `agents/go/executor.go:94` (`executorRunArgs`), `:103`; `agents/linux/install.sh`.
- *Test:* A6.
- *Kvar:* Verklig kärnuppdatering och reboot på Debian, Ubuntu och Rocky, med tom `dpkg --audit`.

**H-10 – Timeout kan lämna en paketoperation i osäkert läge.** Status: KLAR (native BLOCKED).

- *Ändring:*
  - En deadline gäller bara *före* start; efter start finns bara observation och ingen kill.
  - Journalen sparas beständigt före mutation, och ett exklusivt lås omfattar executorn.
  - Hanterarnas lås och aktiva paketprocesser respekteras, och outputen begränsas.
  - Det finns ingen automatisk dpkg-reparation.
  - Windows: execute-workern har ingen timeout, `executor.lock` hålls under hela steget (delningsläge 0) och `Global\_MSIExecute` räknas som aktivitet.
- *Filer:* `agents/go/executor.go:199` (`runBounded`), `:208`; `agents/go/jobstate.go:312`, `:356`; `agents/windows/go/runner_windows.go:90`; `agents/windows/Runner.ps1:469`.
- *Test:* A4, A6.
- *Kvar:* Native, inklusive WUA och WinGet.

**N-03 – Timeout och signaler ska ge unknown.** Status: KLAR (native BLOCKED).

- *Ändring:* Samma semantik i Go/Linux, Go/Windows och Runner.ps1:
  - valideringsfel före mutation ger failed eller action;
  - okänt utfall efter möjlig mutation ger unknown och en lokal spärr;
  - installed eller verified kräver verifiering.
- *Filer:* `agents/go/executor.go:208` (`failureState`), `agents/windows/go/job/*.go`, `agents/windows/Runner.ps1`.
- *Test:* A4, A6.
- *Kvar:* Native.

**N-13 – Undantag under Windows-installation ska ge unknown.** Status: KLAR (PowerShell-körning BLOCKED).

- *Ändring:* Runner.ps1 sparar `mutationStarted` före ändringen. Ett undantag därefter ger unknown och en spärr; ett undantag före ger failed eller action med kod. Go-vägen: ett workerfel ger unknown och en spärr.
- *Filer:* `agents/windows/Runner.ps1`, `agents/windows/go/job/job.go`.
- *Test:* A4 (Go-vägen). `windows-journal.test.ps1` är inte körd.
- *Kvar:* PowerShell 5.1/7 och native.

### P0-C Jobbintegritet och återställning

**H-04 – Claiming ska kunna överges offline utan omkörning.** Status: KLAR (native BLOCKED).

- *Ändring:*
  - Ett claiming-jobb som säkert aldrig startade avslutas lokalt som `CLAIM_ABANDONED`; annars blir det unknown. Ingen automatisk omkörning sker.
  - Repair och upgrade fortsätter bara när aktiv mutation är utesluten (`--maintenance-check`, exitkoderna 0/3/4/5). Windows-Deployment stoppar bara när `executor.lock` hålls.
- *Filer:* `agents/go/executor.go:309`, `agents/windows/go/job/state.go`, `packaging/Windows-Deployment.ps1` (`Get-HomeRecoveryPlan`), `packaging/configure-guard-linux.py`.
- *Test:* A4, A6, A17.
- *Kvar:* Native Windows.

**H-07 – Karantän ska ge en beständig lokal mutationsspärr.** Status: KLAR (native BLOCKED).

- *Ändring:*
  - En korrupt, saknad eller tvetydig journal efter ett påbörjat jobb sätts i karantän (originalet bevaras) och ger en lokal spärr. Spärrkoderna är `OUTCOME_UNKNOWN`, `JOURNAL_QUARANTINED`, `HOLD_UNREADABLE` och `UPGRADE_INCOMPLETE`.
  - Spärren hävs bara lokalt efter kontroll av processer och paketstatus (`release-hold` / `ReleaseHold`).
  - Servern visar `localHold` som en rådgivande status.
  - Inventering fortsätter under spärren.
- *Filer:* `agents/go/jobstate.go:135`, `:149`; `agents/go/executor.go:254`; `agents/windows/go/job/journal.go`; `agents/windows/Runner.ps1`; `packaging/Maint-Windows.ps1`; `schedule.mjs`.
- *Test:* A4, A6, `schedule-claim`.
- *Kvar:* Native.

**N-05 – Ett sent resultat får inte frigöra hosten.** Status: KLAR.

- *Ändring:*
  - Sena resultat för unknown sparas separat som `late_report` och ändrar varken status eller spärr. Idempotens och bindningen till host, kanal och jobb bevaras.
  - En manuell release av running eller unknown kräver färsk inventering och en uttrycklig administratörsattest (`noActiveMutation`, `packageStateChecked`, anteckning). Båda sidor loggas i audit.
- *Filer:* `schedule.mjs:185`, `:1344`.
- *Test:* `job-integrity.test.mjs`, `schedule-claim`.

**N-08 – Permanenta 4xx ska varken ge evig retry eller tyst förlust.** Status: KLAR. Runner.ps1 är inte körd.

- *Ändring:*
  - 400, 404 och övriga 4xx arkiveras lokalt med orsak och synlig diagnostik (`deliveryDiagnostic`), och spärren sätts vid osäkert resultat.
  - 401 och 403 behåller resultatet.
  - 408, 429, 5xx och nätfel ger begränsad backoff.
  - Inventeringen blockeras inte.
- *Filer:* `agents/go/main.go`, `agents/windows/go/job/*.go`, `agents/windows/Runner.ps1:495`, `schedule.mjs:1105`.
- *Test:* A4, A6, `schedule-claim`.
- *Kvar:* Runner.ps1 native.

### P0-D Nätgräns

**H-02 – HTTPS-origin är inte bevis på TLS.** Status: KLAR (Docker-nät och proxy BLOCKED).

- *Ändring:*
  - Uttryckligt transportläge: `tls`, `loopback-proxy`, `isolated-http` eller `test-http`.
  - Forwarded-huvuden godtas bara från betrodda CIDR, med normalisering och avvisning av tvetydiga huvuden.
  - En https-origin som nås utan TLS ger 403 `transport_not_secure`.
  - Ingen tyst klartextfallback. Standardläget i compose är loopback.
  - Host-, Origin- och CSRF-kontrollerna samt Secure-kakor bevaras.
- *Filer:* `network-boundary.mjs:30`, `server.mjs`, `home-https.mjs`, `compose.yaml`, `compose.home-https.yaml`, `.env.example`, `Dockerfile`.
- *Test:* `network-boundary.test.mjs` (6), `home-https.test.mjs`.
- *Kvar:* Referensdrift med Docker-brygga och Synology.

**N-09 – Docker-publicering kräver en verifierad nätgräns.** Status: KLAR (värdregel BLOCKED).

- *Ändring:* README-avsnittet *Docker och brandvägg* beskriver DOCKER-USER med `--ctorigdstport`, nftables och nätbrandvägg, och förklarar att UFW ensamt inte räcker. Compose binder till loopback som standard.
- *Filer:* `README.md`, `compose.yaml`.
- *Test:* A19.
- *Kvar:* Verifiering på en riktig värd.

### P0-E Releasekedja

**H-03 – Dockerfile testade inte separata moduler.** Status: KLAR (`docker build` och CI BLOCKED).

- *Ändring:*
  - Hela modulerna kopieras. Varje Go-modul (agents/go, agents/windows/go, guard, tools/release-sign) vettas och testas, och Windows vettas med korskompilering.
  - Node- och Python-teststeg ingår, och slutimagen kräver en markör från varje teststeg.
  - Läget `PATCHPLAN_PACKAGES=prebuilt` använder signerade paket som verifieras med gaten.
  - CI har ett Linux-jobb och ett Windows-jobb (PS 5.1/7).
  - `.dockerignore` är omskriven som allowlist.
- *Filer:* `Dockerfile:65`, `.dockerignore`, `.github/workflows/ci.yml:22`, `scripts/release-gate.py:31`.
- *Test:* A1–A16 lokalt, A8 för gaten.
- *Kvar:* Riktig `docker build` och CI-körning.

**N-04 – Testa levererad kod och Home-behörigheter.** Status: KLAR (CI BLOCKED).

- *Ändring:* Legacy-tester för Python-pakethanterarna togs bort tillsammans med koden; Go-agenten har motsvarande allowlist-tester. Enterprise-behörighetstester ersattes av Home-tester (`home-access.mjs`). Alla moduler testas i image-bygget.
- *Filer:* `scripts/*`, `Dockerfile`.
- *Test:* A1–A16.

### P1

**H-11 – Transaktionssäker uppgradering och rollback.** Status: KLAR för Linux (testat i chroot). Windows är implementerat men inte kört.

- *Ändring:*
  - Flödet är säkerhetskopia (flushad), fasmarkör, ersättning, verifiering och healthcheck. En avbruten uppgradering blir en dynamisk spärr (`UPGRADE_INCOMPLETE`) tills `repair` / `RecoverUpgrade` har kört.
  - Rollback går ett steg tillbaka till en lokalt verifierad tidigare release: varje fil mot det tidigare godkända manifestet, och policyn får bara skilja sig i pinnen. Den nekas till releaser från före 3.3.0.
  - Policy, token, journal, replay och spärr bevaras, och inga jobb återaktiveras.
  - Windows har `-Operation Rollback` och `RecoverUpgrade`.
- *Filer:* `packaging/upgrade-linux.py` (`recover_interrupted` :188, `rollback` :251), `packaging/maint-linux.py`, `packaging/Upgrade-Windows.ps1`, `packaging/Maint-Windows.ps1` (`Invoke-Rollback`), `agents/go/jobstate.go`.
- *Test:* A17 (krasch under uppgradering, manipulerad backup, ett steg) och A18 (ingen rollback till före 3.3.0).
- *Kvar:* Windows native och test med full disk.

**H-08 – Global inloggningsspärr möjliggör utlåsning.** Status: KLAR.

- *Ändring:* Gränser per källa och per konto, med begränsat minne och backoff. Audit sker i containerloggen och i `security_audit`. Källan tas från betrodda proxyhuvuden enligt D. Rätt administratör från en annan källa låses inte ute. Ingen TOTP har lagts till.
- *Filer:* `home-login.mjs:62`, `server.mjs`.
- *Test:* `login-limits.test.mjs` (4).

**H-06 – Replay-kataloger växer.** Status: KLAR för Guard (diskfull native BLOCKED).

- *Ändring:*
  - Markörer `u-<deadline>-<id>` skrivs under ett exklusivt lås, och rensning sker först efter att en beständig, monoton gräns har sparats. En deadline vid eller under gränsen nekas, så gamla jobb blir aldrig giltiga igen vid klockförskjutning, omstart eller restore.
  - En korrupt gräns eller full disk ger stängt läge.
  - Legacy-markörer `used-<id>` viks in.
- *Filer:* `guard/replay.go:143`.
- *Test:* A2.
- *Kvar:* Diskfullt på ett riktigt filsystem.

**N-06 – Konsekvent paketgrammatik och strikt JSON.** Status: KLAR (Runner.ps1 inte kört).

- *Ändring:* `shared_strict.go` finns i tre identiska kopior och kontrolleras av ett skript. Den nekar dubbletter, skiftlägesvarianter, okända fält och tvetydiga namn. Runner.ps1 `Test-PackageName` följer samma regler, och servern levererar KB-undantag med versaler.
- *Filer:* `guard/shared_strict.go:27`, `agents/go/shared_strict.go`, `agents/windows/go/job/shared_strict.go`, `scripts/check-shared-sources.py`, `agents/windows/Runner.ps1`, `schedule.mjs`.
- *Test:* A2, A6, A14.

**H-13 – Restore kan lämna gamla token, sessioner och inkonsistenta jobb.** Status: KLAR.

- *Ändring:*
  - Restore sker alltid till en ny fil och kräver `--tokens=revoke|keep`.
  - `revoke` ersätter alla token.
  - `keep` behåller bara token som fortfarande finns i den nuvarande databasen för samma host och kanal, och nekas om den saknas. En återkallad token aktiveras alltså aldrig igen.
  - Planer och rapportutskick pausas, väntande jobb avbryts och pågående blir unknown.
  - Sessioner avslutas vid omstarten.
  - Restore loggas i audit.
- *Filer:* `backup.mjs:43`, `README.md`, `MIGRATION-ROLLBACK.md`.
- *Test:* `schedule-claim`: revoke, keep med reconciliation, keep utan databas.
- *Kvar:* Drift i container.

**N-14 – Boot-identitet i Windows.** Status: KLAR (native BLOCKED).

- *Ändring:* `bootid=<räknare>;tick=<ms>` byggs från `PrefetchParameters\BootId` och `TickCount64`. En ny boot godtas bara om räknaren har ändrats eller upptiden minskat. Legacy-tider jämförs med två minuters marginal, aldrig som strängar. Inget falskt verified.
- *Filer:* `agents/windows/go/job/state.go`, `agents/windows/Runner.ps1:377`.
- *Test:* A4.
- *Kvar:* Native på Windows 11 och Server 2022/2025, inklusive Fast Startup.

**H-09 – Guard-versionen ska komma från den faktiska komponenten.** Status: KLAR.

- *Ändring:*
  - `patchplan-guard version` finns. Agenterna rapporterar den installerade Guard-versionen eller `GUARD_VERSION_UNKNOWN`, och `build.py` binder versionen.
  - Agenter äldre än 3.2.0 är *inventory-only*: de får inga underhållserbjudanden och deras claim nekas med 403, men inventering och Trivy fortsätter. Agent status visar *Update required · Inventory only*.
  - API 1 behålls.
  - Kompatibilitetsmatrisen anger lägsta säkerhetsversion och ordningen för server- och agentuppgradering.
- *Filer:* `guard/main.go`, `schedule.mjs:107`, `public/app.js`, `docs/COMPATIBILITY.md`.
- *Test:* `schedule-claim` (inventory-only, claim nekas, uppgraderad agent får jobbet), A2.

**H-12 – Privilegierade installationsskript och argument per hanterare.** Status: KLAR (native BLOCKED).

- *Ändring:* `docs/SECURITY-MODEL.md` anger exakta argument per hanterare (apt, dnf/dnf5, zypper, apk, WUA, WinGet), undantagsmekanismer, förkontroller och allowlist, och att ett namn aldrig kan tolkas som en flagga. Dokumentet säger också att legitima paket kör privilegierade skript och att serverstyrda undantag inte är en lokal säkerhetsgräns. Profilerna Managed, Full, Inventory och Restricted är verifierade mot `guard/main.go`.
- *Filer:* `docs/SECURITY-MODEL.md`, `agents/go/main.go:970`.
- *Test:* A6 (allowlist).
- *Kvar:* Native körning per hanterare.

**N-07 – Dokumentera Guards garantier.** Status: KLAR (dokumentation).

- *Ändring:* Dokumentationen beskriver vad Guard garanterar: integritet, UTC-fönster, flaggor, jobbform, Restricted-signatur, replay och frekvens (ett jobb per minut, en omstart per dygn). Den beskriver också vad Guard inte garanterar: paketinnehåll, lokal root och inventering som oberoende bevis.
- *Filer:* `docs/SECURITY-MODEL.md`.
- *Test:* Granskad mot koden.

### P2

**H-14 – Ta bort legacy först efter reachability-kontroll.** Status: KLAR.

- *Ändring:* Reachability kontrollerades för imports, Dockerfile, build.py, `.dockerignore`, rutter och tester. Därefter togs `security.mjs`, `agent-download.mjs`, Python-agenten och inventeringen samt `Get-PatchplanAgent.sh/.ps1` bort i en separat commit (`53e16c6`). Licenser och använda komponenter behölls.
- *Test:* A1, `server-lock`.

**N-12 – Rensa oanvänd Enterprise- och legacy-kod.** Status: KLAR.

- *Ändring:*
  - Enterprise-grenarna i `schedule.mjs` är borta; `scheduler({enterprise:true})` kastar.
  - Död TUF-, releaseProof- och versionIsNewer-kod är borttagen, liksom bootstrapTicket.
  - Enterprise-registrerings-UI:t (certifikatidentitet, agent-check) och Enterprise-parametrar i server- och TLS-koden är borta.
  - Integrationsexportens fråga mot den obefintliga tabellen `signing_agent` är borttagen.
  - SMTP-meddelandet har Home-text.
- *Filer:* `schedule.mjs`, `public/app.js`, `server.mjs`, `home-access.mjs`, `home-https.mjs`, `integration-export.mjs`, `reports.mjs`, `agents/go/main.go`, `agents/windows/Transport.ps1`.
- *Test:* A1, `frontend-safety`, `integrations`.
- *Kvar:* Agenternas rapportfält för äldre `signingMode` och TUF finns kvar men styr inget.

**H-15 – Frontend, beroenden och basbilder.** Status: KLAR. Digest-pinning och govulncheck är BLOCKED.

- *Ändring:*
  - Alla innerHTML-sinks med agent- och användardata är granskade (escaping, URL-kodning, CSV-formelskydd).
  - CSP är skärpt: `object-src 'none'`, `base-uri 'none'`, `form-action 'self'` och COOP, utan inline-skript.
  - `npm audit` ger 0 sårbarheter. Go-modulerna har inga externa beroenden.
  - Webbens cachetaggar och compose-taggen följer serverversionen.
- *Filer:* `worker/index.js:5`, `public/*`, `compose.yaml`.
- *Test:* `frontend-safety.test.mjs` (5), A20.
- *Kvar:* Digest-pinnade basbilder (inget registry) och govulncheck (ingen proxy.golang.org).

**N-16 – Digest-pinnade byggmiljöer och bytejämförelse.** Status: DELVIS.

- *Ändring:* ZIP-poster lagras okomprimerat med fast ordning och fasta tidsstämplar, och ett test bygger två rena byggen och jämför byte för byte.
- *Filer:* `packaging/build.py`, `scripts/reproducible-build.test.py`.
- *Test:* A13: 16 identiska filer med go1.24.7.
- *Kvar:* Go 1.27.5 och digest-pinnade bilder (BLOCKED). Signaturer är deterministiska (Ed25519), så signerade artefakter skiljer sig inte mellan byggen med samma nyckel.

**N-11 – Hemligheter via filer som standard.** Status: KLAR.

- *Ändring:* `compose.secrets.yaml` med `_FILE`. Servern varnar vid start om lösenord ligger i miljövariabler, och befintliga miljövariabler fungerar fortfarande. Filen har företräde, och inga hemligheter finns i loggar, fixtures eller ZIP.
- *Filer:* `compose.secrets.yaml`, `server.mjs`, `README.md`.
- *Test:* A19, `smtp.test.mjs`.

**N-15 – Resursgränser.** Status: DELVIS.

- *Ändring:* Compose-gränser för minne, swap och CPU (konfigurerbara). Trivy har timeout, en leasad kö och en storleksgräns för rapporten, och PDF-rapporter har radgränser.
- *Filer:* `compose.yaml`.
- *Test:* A19.
- *Kvar:* Belastningstest (BLOCKED).

**N-10 – Sommartidsglapp.** Status: KLAR.

- *Ändring:* En saknad lokal tid flyttas fram med glappets längd och ger en varning i UI:t och i loggen. En dubblerad tid körs en gång.
- *Filer:* `schedule.mjs:60`, `public/scheman.js`.
- *Test:* `dst.test.mjs` (Europe/Stockholm vår och höst, deduplicering).

## 3. Kompletterande granskning (tidigare ogranskade filer)

Följande har granskats:

- Windows: Install-Runner, Setup, Configure-Guard, Uninstall-Runner och Inventory
- rapporter: report-pdf och reports
- integrationer (export, service, sbom)
- inventering: inventory, trivy-central och vulnerabilities
- frontend
- alla SQL-migreringar

Kontrollerna avsåg ACL, reparse points, path traversal, injection, SSRF, XSS, exportbehörighet, dataläckage, resursgränser och loggning.

**R-01** `integration-export.mjs` (tidigare rad 12–15). Prioritet P2. Åtgärdat (`0067531`).

- *Evidens:* Exporten frågade `signing_agent`, en tabell som Home aldrig skapar.
- *Konsekvens:* En policy med `signing:true` fick integrationsexporten att fallera ("Export failed").
- *Test:* `integrations.test.mjs`.

**R-02** `reports.mjs:31`. Prioritet P3. Åtgärdat (`166c139`).

- *Evidens:* Home-servern visade felmeddelandet "Enterprise mode requires starttls or tls".
- *Konsekvens:* Vilseledande text och förväxling av editioner.
- *Test:* –

**R-03** `public/*.html`, `public/*.js`, `compose.yaml`. Prioritet P3. Åtgärdat (`fd47c3b`).

- *Evidens:* Webbens cachetaggar var `?v=3.2.3`, och en sida hade `2.0.98`. Compose-imagen taggades `patchplan-home:3.2.3`.
- *Konsekvens:* Fel versionsbeteckning och förväxlingsrisk vid rollback. Svaren är `no-store`, så ingen gammal JS cachades.
- *Test:* `frontend-safety` (versionskonsistens).

**R-04** `public/app.js` (tidigare `agentTokenForm`, `certificatePreparation`, agent-check). Prioritet P2. Åtgärdat (`00602e1`).

- *Evidens:* Enterprise-registreringsflödet fanns kvar men var oåtkomligt.
- *Konsekvens:* Död kod och förväxlingsrisk.
- *Test:* `frontend-safety`.

**R-05** `agents/windows/Install-Runner.ps1:259`, `packaging/Windows-Deployment.ps1:59`. Prioritet P2. **Inte ändrat; redovisas som risk R-W1.**

- *Evidens:* Den schemalagda uppgiften har `ExecutionTimeLimit` 12 h.
- *Konsekvens:* Windows avslutar uppgiftsprocessen efter 12 timmar. Journal schema 2 och `executor.lock` ger då `OUTCOME_UNKNOWN` och en spärr, ingen tyst frigivning.
- *Test:* BLOCKED. En ändring kräver native verifiering (T34).

**R-06** `trivy-central.mjs:216–220`. Prioritet P3. Ingen ändring.

- *Evidens:* Trivy-rapportens storlek kontrolleras först efter att den skrivits.
- *Konsekvens:* Diskanvändningen begränsas indirekt av indatagränserna (20 000 paket, 8 MiB evidens) och av en timeout på 4 minuter.
- *Test:* –

**R-07** `integrations/service.mjs` (`destination`). Prioritet: info. Ingen ändring.

- *Evidens:* Destinationer i RFC 1918-nät är tillåtna.
- *Konsekvens:* Det är avsiktligt (interna SIEM-system). Policyn är en skrivskyddad fil som administratören monterar, och den kräver HTTPS, fast IP, matchande DNS och certifikatverifiering.
- *Test:* –

**R-08** `home-login.mjs:163–180`. Prioritet: info. Ingen ändring.

- *Evidens:* Användarnamnet (högst 64 tecken) loggas vid misslyckad inloggning.
- *Konsekvens:* Ett lösenord som skrivits i fel fält kan hamna i containerloggen. Loggen är JSON-kodad, så loggen kan inte injiceras.
- *Test:* –

Övrigt utan anmärkning:

- Configure-Guard höjer aldrig rättigheter vid refresh och kontrollerar reparse points och ACL.
- Install-Runner sätter privata ACL och ägare.
- Rapport-PDF:en sanerar tecken (WinAnsi).
- SMTP-avsändare och mottagare valideras, och nodemailer har fil- och URL-åtkomst avstängd.
- SBOM-exporten kräver admin på serversidan.
- SQL-migreringarna är bara tillägg.

## 4. Avvikelser och begränsningar

| Avvikelse | Motivering och hantering |
|---|---|
| Linux-agenten testas lokalt med Go 1.24.7 via `agents/go/alt.mod` (exkluderad från git och byggkontext) | Go 1.27 kan inte hämtas. Ny Go-kod skrivs så att den bygger med 1.24. Image och CI använder 1.27.5. |
| PowerShell-koden är bara strukturkontrollerad (`check-ps-structure.py`) | Ingen PowerShell eller Windows; installationen blockerades av sessionens säkerhetsspärr. PS-testerna finns och körs av CI:s Windows-jobb, som inte har körts. |
| Node 22 lokalt, Node 26 i imagen; Python 3.13 lokalt, 3.12 i paketsteget | Inga versionsberoende API:er används. Bekräftas av image-bygget (BLOCKED). |
| Chroot-testet använder fixture-Guard och fixture-runtime | De riktiga implementationerna testas i Go-enhetstesterna (A2, A6). |
| Basbilder är inte digest-pinnade | Inget registry. Gaten kräver pinning för release. |
| Ingen produktionsnyckel | Avsiktligt; bara fixture-nycklar i testerna. |

## 5. Ändringar utöver de 31 fynden

Alla är inom specifikationens ram men redovisas separat:

- **Agenter äldre än 3.2.0 får bara inventering** (`b6b8e1b`). Det följer av H-09 ("Äldre agenter får inte kringgå nya säkerhetskrav") och är en beteendeändring för 3.1.x-värdar fram till lokal uppgradering. API 1 behålls.
- **Chroot-testmiljön** gjordes körbar (`a59ecca`); det rör bara testinfrastruktur.
- **Versionskonsistens** för cachetaggar och compose-tagg (`fd47c3b`, R-03).
- **README omskriven för 3.3.0.** Äldre versionsanteckningar har flyttats till ett historikavsnitt, och `CHANGELOG.md` har fått en post.
- **Inga nya produktfunktioner**, ingen TOTP och ingen ändring av databasschemat utöver två kolumner (`schedule_result.late_report`, `schedule_runner.local_hold`).

## 6. Kvarvarande risker och blockerare

Se `IMPLEMENTATION_STATUS.md` (*Kvarvarande risker och blockerare*). De viktigaste:

1. Native-matrisen och PowerShell är okörda. Windows-koden kan innehålla fel som bara syns vid körning.
2. Docker-bygget och CI är okörda; slutimagen är inte byggd eller skannad.
3. Förtroendet vilar på att administratören jämför launcherns SHA-256 med ett trust-blad som publiceras utanför servern.
4. En postinst som startar en daemon direkt, utan systemctl, kan ligga kvar i executor-unitens cgroup. Det påverkar inte spärrlogiken.
5. R-W1 (12-timmarsgränsen i Windows schemaläggare).

## 7. Godkännande

Ingen publicering, ingen ny baseline och ingen produktionsinstallation har gjorts. Leveransen är en utvecklingskandidat och väntar på ägarens beslut. Release kräver att blockerarna i avsnitt 6 och TEST-MATRIX åtgärdas, att native-evidens tas fram och att paketen signeras med ägarens nyckel.
