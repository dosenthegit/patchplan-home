# Patchplan Home 3.3.0 – svar på korsgranskning K-10–K-13

**UTVECKLINGSKANDIDAT – EJ RELEASEGODKÄND.** Patchplan Home 3.2.3 förblir officiell baseline. Dokumentet gäller endast Patchplan Home Edition; ingen Enterprise-kod har införts.

## 0. Utgångsläge och ramar

| Post | Värde |
|---|---|
| Uppdrag | `Patchplan-Home-3.3.0-Uppdrag-Claude-K10-K13.md` |
| Indata | `patchplan-home-3.3.0-dev-crossreview-fixed-EJ-RELEASEGODKAND.zip`, SHA256 `e6c2dc7d51e9d35f9e5f5df624ea269abef48e4546eaa20cd278de246326231f`. Värdet stämmer med SHA256SUMS, och trädet är identiskt med commit `116570a`. |
| Versioner (oförändrade) | Server 3.3.0, agent, paket och Guard 3.2.0, agent-API 1 |
| Bevarat | K-01–K-09, H-01–H-15 och N-01–N-16. Alla tidigare negativa tester finns kvar och passerar. |
| Inte gjort (enligt uppdraget) | Produktionssignering, publicering, ändrad officiell baseline och fullständig native-acceptanstestning |
| Commits | `7996a47` (K-12), `02800e4` (K-11), `6f1d74b` (K-10), `02d215c` (§6), `3ab67d5` (K-13), därefter leveranscommiten med dokumentationen |

Alla fynd verifierades självständigt mot källkoden innan något ändrades. Radnummer nedan avser leveransens HEAD.

Ingen simulering redovisas som Docker-bygge. Arbetsmiljön saknar Docker-daemon och registry-åtkomst. Byggstegen har därför återskapats och körts med `scripts/docker-build-sim.py`, som skriver `SIMULATION (not a Docker build)` i varje utskrift.

## K-10 (P0) – `package.json` saknades i `packages-prebuilt`

**Bekräftat problem.** Steget `packages-prebuilt` i Dockerfile kopierade verifieraren, gaten och paketen, men inte `package.json`. Gaten läser `ROOT / 'package.json'` i `verify_packages` (`scripts/release-gate.py` rad 107–108) för att jämföra paketens komponentversioner. I ett prebuilt-bygge skulle därför `--scope signing` avbrytas med `FileNotFoundError` i stället för att verifiera paketen. Hela den signerade byggvägen var oanvändbar.

**Grundorsak.** Komponentverifieringen i gaten lades till i K-06 utan att stegets COPY-lista uppdaterades. Ingen test körde steget med sin egen filstruktur.

**Åtgärd.** `Dockerfile` rad 108–113: steget kopierar nu exakt verifieraren, gaten, `package.json` och paketen, med en kommentar om varför. Den onödiga `COPY Dockerfile Dockerfile` togs bort ur steget. Komponentverifieringen behölls oförändrad. Inga privata nycklar finns i steget.

Signeringskontroll och godkännande är fortfarande åtskilda. Steget skriver `NOT a release approval (EJ RELEASEGODKÄND)`, och releaseacceptans kräver hela gaten.

**Filer.** `Dockerfile` (rad 108–113); `scripts/docker-build-sim.py` (ny, simulatorn); `scripts/docker-build-sim.test.py` (ny); `.github/workflows/ci.yml` (rad 32, sviten är obligatorisk i Linux-jobbet); `scripts/ci-workflow.test.py`.

**Regressionstester** (`docker-build-sim.test.py`, stegstrukturen rekonstrueras ur den riktiga Dockerfile och `.dockerignore`):

| Fall | Resultat |
|---|---|
| prebuilt med korrekt signerade paket | PASS. Utskriften innehåller `NOT a release approval`. |
| Dockerfile-variant utan `COPY package.json package.json` | FAIL med `package.json` saknad. Testet visar att felet fanns. |
| paket signerade med angriparens nyckel | nekas |
| främmande publik nyckel | nekas (`Not a Patchplan Home release index`) |
| manipulerat paket | nekas |
| fel komponentversion (agent 3.1.9) | nekas (`Package component versions differ`) |
| ofullständig uppsättning | nekas (`does not list exactly the files`) |

**Faktiskt resultat.** PASS (simulering). Ett faktiskt `docker build --build-arg PATCHPLAN_PACKAGES=prebuilt` är BLOCKED.

**Kvarvarande risk.** Ett riktigt Docker-bygge kan visa skillnader som simuleringen inte ser, till exempel apt-get eller basimagens innehåll. Det första bygget görs av releasebyggaren.

**Commit.** `6f1d74b`.

## K-11 (P0) – workflowfilen saknades i byggkontexten

**Bekräftat problem.** `scripts/ci-migration.test.py` läste `.github/workflows/ci.yml`. `.dockerignore` är en allowlist som börjar med `*` och släppte aldrig in `.github`, så sviten måste falla i Docker-steget `test-python`.

**Grundorsak.** Den funktionella migreringssviten och de statiska workflowkontrollerna låg i samma fil. Byggkontexten kontrollerades inte mot de filer som testerna läser.

**Åtgärd.**
- Testerna delades upp. `scripts/ci-migration.test.py` är nu enbart funktionell (rad 58 hänvisar till den statiska kontrollen). Den nya `scripts/ci-workflow.test.py` innehåller de statiska kontrollerna:
  - ingen felmaskering;
  - release-readiness beror på alla övriga jobb;
  - `if: always()` bara för uppladdning;
  - exakt migreringskommando;
  - ingen baselinedigest i en CI-variabel;
  - readiness kräver migrerings-PASS för rätt commit;
  - obligatoriska sviter i Linux-jobbet;
  - alla PowerShell-tester i Windows-jobbet.
- `.dockerignore` rad 33–35 släpper in exakt `!.github/workflows/ci.yml`, efter den inledande regeln `*` som utesluter allt. Ingen annan fil under `.github` följer med.
- Båda sviterna körs i Docker-steget (`Dockerfile` rad 89) och i CI (`ci.yml` rad 32).

Regelordningen verifierades med moby-mönstermatchning i simulatorn. Den sista matchande regeln avgör, och undantaget kommer efter `*`. Senare uteslutningar (`**/__pycache__`, `**/node_modules`, `**/.env` …) träffar inte filen.

**Filer.** `.dockerignore` (rad 33–35), `scripts/ci-migration.test.py`, `scripts/ci-workflow.test.py` (ny), `Dockerfile` (rad 89), `.github/workflows/ci.yml` (rad 32).

**Regressionstester.**
- Isolerad byggkontext (`docker-build-sim.test.py`): kontexten innehåller `.github/workflows/ci.yml` och ingenting annat under `.github`. En miniversion av test-steget (`COPY . .`, därefter båda sviterna) ger PASS. Med en `.dockerignore` utan regeln blir det FAIL och felet nämner `ci.yml`.
- `ci-migration.test.py`: ett misslyckat migreringstest ger aldrig PASS, och en saknad eller manipulerad baseline ger aldrig PASS.
- `ci-workflow.test.py`: readiness beror på alla jobb, och ingen felmaskering finns.

**Faktiskt resultat.** PASS (statisk analys och simulering). Ingen svit hoppades över. En CI-körning är BLOCKED.

**Kvarvarande risk.** Ingen utöver att CI inte har körts här.

**Commit.** `02800e4`.

## K-12 (P1) – robust Dockerfile-tolkning

**Bekräftat problem.** Följande gick förbi digestkontrollen i gaten:
- `FROM\tnode:26`;
- `RUN\t--mount=from=…`;
- JSON-formen `ADD ["…", "…"]`;
- `COPY\t--from=…`.

Instruktioner och flaggor tolkades med mellanslagsantaganden.

**Grundorsak.** Gaten använde en radbaserad tolkning med fasta prefix i stället för BuildKits lexikala regler.

**Åtgärd.** `scripts/release-gate.py` innehåller en ny tolkare: klassen `Instruction` (rad 150), `parse_dockerfile` (rad 158), `_expand` (rad 239) och `check_dockerfile` (rad 258). Den hanterar:
- godtyckliga blanksteg och tabbar;
- skiftlägesokänsliga instruktioner;
- radfortsättningar där kommentarer och tomma rader hoppas över;
- parserdirektiv (`syntax`, `escape`, `check`) bara överst;
- flaggor per instruktion mot en allowlist;
- JSON-form för COPY/ADD;
- `RUN --mount` med alla nycklar;
- `--platform`;
- steg och numrerade referenser, som måste vara tidigare steg;
- globala och lokala `ARG`;
- digests med exakt 64 små hex-tecken.

Gaten nekar uttryckligen:
- okända flaggor och instruktioner;
- heredocs;
- andra escape-tecken än `\`;
- oläsbar JSON-form;
- oläsbara `--mount` och annoteringar;
- oavslutade fortsättningar;
- variabelsyntax som inte kan lösas upp;
- `RUN --network` annat än `default` eller `none`, och `RUN --security` annat än `sandbox`;
- fjärr-URL som källa;
- `ONBUILD`;
- instruktioner före första `FROM`;
- en opinnad extern frontend i `# syntax=`.

Externa byggkontexter behandlas i K-13.

**Filer.** `scripts/release-gate.py` (rad 140–365), `scripts/release-gate.test.py` (`dockerfile_tests`, rad 178), `docs/RELEASE-ACCEPTANCE.md` (avsnitt 3).

**Regressionstester.** 7 godtagna och 49 nekade fall. De täcker de fall uppdraget kräver: tabbar, blandade blanksteg, skiftläge, fortsättningar med kommentarer, JSON-former, flaggor, RUN-mounts, BuildKit-direktiv, externa frontends, steg, globala och lokala ARG och digests. Alla tidigare negativa K-03-fall finns kvar, och repots opinnade Dockerfile nekas fortfarande.

**Faktiskt resultat.** PASS.

**Kvarvarande risk.** Framtida Dockerfile-syntax som tolkaren inte känner till nekas (fail closed) och kräver en granskad utökning.

**Commit.** `7996a47`.

## K-13 (P1, obligatorisk före release) – kedjan commit → Dockerfile → byggkonfiguration → image → CVE-skanning → signerad evidens

**Bekräftat problem.**
- `main` läste `args.dockerfile.read_text()`, alltså vilken fil som helst och oavsett commit.
- Server-image-evidensen hade bara `image: {ref, digest}` och `baseImages`.
- Det fanns ingen koppling till Dockerfile-innehållet, build-argumenten, byggkontexterna eller skanningen.
- En tagg kunde stå som referens.
- Loggar från ett annat bygge kunde återanvändas.

**Grundorsak.** K-01 band evidensen till commit och releaseindex, men byggsteget behandlades som en självdeklarerad digest.

**Åtgärd** (`scripts/release-gate.py`):

| Krav i uppdraget | Genomförande |
|---|---|
| 1. Dockerfile finns i commiten och stämmer | `committed_dockerfile` (rad 682): `--dockerfile` måste vara `ROOT/Dockerfile`, ingen annan sökväg och ingen symlänk. Byten jämförs med `git show <commit>:Dockerfile`. Pinning kontrolleras på de committade byten. |
| 2. Alternativ Dockerfile kan inte godkänna | Som ovan. Dessutom krävs `build.dockerfile == "Dockerfile"` och provenance-fälten `entryPoint`/`path` och `filename` = `Dockerfile`. |
| 3. Dockerfile-SHA-256 i signerad evidens | `release.dockerfileSha256` i varje dokument och `build.dockerfileSha256` i server-image. Båda jämförs med commitens blob. |
| 4. Effektiva build args och externa kontexter | `build.buildArgs` måste vara exakt `PATCHPLAN_PACKAGES=prebuilt` och `PATCHPLAN_RELEASE_PUBKEY=<--pubkey>`. `build.buildContexts` måste vara `{}`. Provenance kontrolleras: samma build-args, inga `context:`/`input:`-parametrar, inga extra lokala kontexter och inga okända frontend-parametrar (allowlist i `release/acceptance-requirements.json` rad 455). |
| 5. Upplösta basdigests | `build.baseImages` måste vara exakt den pinnade mängden. Provenance-material (`pkg:docker/…`) måste vara exakt de pinnade digests, både i SLSA v0.2 och v1. |
| 6. Slutlig image-digest bunden till bygg- och skanningsevidens | Byggmetadatans `containerimage.digest` måste vara index- eller manifestdigesten och `containerimage.config.digest` måste vara image-ID:t. Skanningens mål och rapport gäller manifestdigesten. Varje server-image-logg har `IMAGE <digest>`. |
| 7. Skanningen omfattar exakt godkänd image | Trivy-rapporten måste ha `ArtifactName` = `scan.target` (`…@<manifestDigest>`), `Metadata.ImageID` = image-ID:t och manifestdigesten i `RepoDigests`. `CreatedAt` måste ligga inom evidensperioden. CRITICAL kräver ett skriftligt undantag, och undantag utan fynd nekas. |
| 8. Ändrad tagg godkänns inte | `image.ref` måste vara `<repo>@sha256:<godkänd digest>`. PASS-utskriften anger den godkända manifestdigesten och att taggar inte godkänns. |
| 9. Ändrad källkod, Dockerfile, byggkonfiguration eller artefakt ogiltigförklarar | Ändrad källkod ger ny commit och nytt `sourceTree`. Ändrad Dockerfile ger ny hash. Ändrad byggkonfiguration ger andra build-args eller annan provenance. Ändrad artefakt ger andra artefakthashar och annan indexhash. |
| 10. Skilj manifest-, index- och lokal image-digest | Tre skilda fält som måste vara olika. `manifestFile` hashas till `manifestDigest`, och manifestets `config.digest` måste vara `imageId`. `indexFile` hashas till `indexDigest` och måste lista exakt detta manifest för `linux/amd64`. |

Releasenyckel, acceptansnyckel, lokalt förtroende, CI-attestationer och manuell native-evidens är oförändrade.

Evidensschemat är nu `patchplan-home-acceptance-evidence-v2`, och kravfilen är `patchplan-home-acceptance-requirements-v2`. Evidens i v1 nekas med meddelandet att den måste spelas in på nytt; den godtas aldrig tyst.

**Övriga filer.**
- `release/acceptance-requirements.json`: v2, `obsoleteEvidenceSchemas` och policyn `serverImage`.
- `scripts/acceptance-evidence.py`:
  - `record --image/--image-metadata` skriver `IMAGE`-raden och är obligatoriskt för server-image;
  - `assemble` tar Dockerfile-hashen och trädet från commiten (`--repo`) och härleder digests ur manifest, index och metadata.
- `scripts/acceptance_fixture.py`: syntetisk byggmetadata, manifest, index och Trivy-rapport; `rehash`.
- `.github/workflows/ci.yml` rad 38–46: CI-imagen är ett utvecklingsbygge vars metadata sparas (`--metadata-file`). CI bygger eller publicerar aldrig en release-image, vilket `ci-workflow.test.py` kontrollerar.
- `docs/RELEASE-ACCEPTANCE.md` avsnitt 4.2 och 4.4 (kedja och förfarande), `ACCEPTANCE-TEST-PLAN.md` (`docker-build`, `image-scan`, avsnitt 7), `docs/COMPATIBILITY.md`, `README.md`, `MIGRATION-ROLLBACK.md` 2.4.

**Regressionstester** (`scripts/release-gate.test.py`, rad 378–630). Fixtures och engångsnycklar skapas i temporära kataloger, och de positiva CLI-testerna körs från ett engångsförråd med committad, pinnad fixture-Dockerfile.

| Uppdragets fall | Test |
|---|---|
| Dockerfile utanför commit | CLI, `Dockerfile is not part of commit` |
| Ändrad Dockerfile | ocommittad (`differs from the Dockerfile in commit` och `uncommitted changes`) och committad efter evidensen (`Dockerfile SHA-256 differs`) |
| Alternativ Dockerfile | CLI: annan sökväg, `Dockerfile.alt` och symlänk. Evidens: `build.dockerfile`. Provenance: `entryPoint`/`path` och `filename`. |
| Fel hash | `release.dockerfileSha256` och `build.dockerfileSha256` |
| Fel build args | dev-värde, annan nyckel, extra argument; avvikande provenance |
| Otillåtna kontexter | `build.buildContexts`, `context:`-parameter, extra `locals`, okänd parameter |
| Avvikande basdigests | `build.baseImages` och provenance-material |
| Skanning av annan image | annat `ImageID`, andra `RepoDigests`, mål som tagg, gammal rapport |
| Saknad image-digest | `manifestDigest` saknas, `imageId` tomt, identiska digests, tagg som referens, annan digest i referensen |
| Evidens från annan commit eller tidigare bygge | annan commit; ändrad källkod (`sourceTree`); loggar med en annan image-digest |
| Manipulerad eller osignerad evidens | ändrad byggmetadata, manifest och rapport (hash); ändrat dokument (signatur); saknad signatur |
| Syntetisk evidens | `synthetic: true` nekas (funktion och CLI) |
| Övrigt | v1-evidens; CRITICAL utan undantag, med giltigt undantag (godtas), med för kort motivering och med inaktuellt undantag; target och plattform; manifest som inte refererar image-ID:t; index utan manifestet; provenance utan vcs-revision eller med `-dirty`; provenance i SLSA v1-form (godtas och nekas) |

Inspelningsverktyget testas för server-image med `record --image-metadata` och `assemble`; gaten godtar resultatet. Ett `record` utan `--image` nekas.

Fem mutationer har kontrollerats: att stänga av IMAGE-bindningen, källträdskontrollen, materialkontrollen, skanningstidskontrollen eller blobjämförelsen får testsviten att fallera.

**Faktiskt resultat.** PASS (48 nekade och 2 godtagna K-13-fall, alla CLI-fall och inspelningsverktyget).

**Kvarvarande risker.**
- Tolkningen av verklig `buildx --metadata-file` och provenance (SLSA v0.2 och v1) följer den dokumenterade strukturen men har inte körts mot ett riktigt bygge. Avviker fältplaceringen, till exempel för vcs-revisionen, nekar gaten (fail closed). Kontrollen måste då justeras och granskas; den får inte tas bort.
- Gaten kan inte verifiera Sigstore offline. Det steget vilar, som tidigare, på ägarens granskning och acceptanssignatur.
- Byggkontextens innehåll är bundet genom commit, källträd och provenancens vcs-revision. En byggare som medvetet bygger från ett annat träd men skriver commitens revision i provenance upptäcks bara genom CI-attestationen och ägarens kontroll av den.

**Commit.** `3ab67d5`.

## §6 – byggkedjan som helhet (redovisas separat)

Granskat:
- samtliga `COPY`/`ADD` i alla steg;
- `.dockerignore` (moby-mönster, sista matchande regel);
- filer som testerna läser;
- transitiva runtime-importer i slutsteget;
- exit-koder och markörfiler (`*.passed`, `packages-mode`);
- versionskonsistens (`check-shared-sources.py`, komponentversioner i gaten);
- skillnaden mellan dev-bygge (`build`) och signerat bygge (`prebuilt`).

| Fynd | Grundorsak | Åtgärd | Test | Commit |
|---|---|---|---|---|
| **I-1:** `test-node` saknade `compose.yaml`. `frontend-safety.test.mjs` (”web cache version and compose image tag follow the server version”) läser filen, så Node-sviten skulle ha fallerat i Docker-bygget. | Filen var utesluten av `.dockerignore` och kopierades inte. | `.dockerignore` rad 10 (`!compose.yaml`) och `Dockerfile` rad 76–77 (`COPY compose.yaml compose.yaml` med kommentar) | A30: före åtgärden FAIL med ENOENT, efter åtgärden PASS. `docker-build-sim.test.py` kontrollerar att kontexten innehåller `compose.yaml`. | `02d215c` |
| I-2: `COPY Dockerfile Dockerfile` i `packages-prebuilt` behövdes inte | Kvarleva | Borttagen tillsammans med K-10 | A29 | `6f1d74b` |
| I-3: CI-imagens identitet sparades inte | Inget krav fanns | `--metadata-file` och uppladdning (utvecklingsbygge, inte release) | A28 | `3ab67d5` |
| I-4: risktabellen i IMPLEMENTATION_STATUS angav fortfarande 12 timmars gräns (R-W1), trots att K-04 åtgärdat den | Dokumentationen var inte uppdaterad | Raden och beslutet T34 markerade som ersatta av T42 | Granskning | leveranscommit |

Inga andra saknade filer hittades. Simuleringen körde `build`, `build-args`, `packages-build`, `test-node` (130 Node-tester) och `test-python` (alla Python-sviter i steget) med värdens verktyg och fick PASS.

Följande noteras som **inte verifierat**:
- apt-get-steg;
- Go-bygget i `go-agent`, som ersattes av fixture-binärer (Go-sviterna körs separat, A2–A6);
- RUN i slutsteget;
- COPY från den externa trivy-imagen (`/usr/local/bin/trivy` och CA-filen).

Slutstegets RUN simulerades separat i `/tmp` (A31). `npm ci --omit=dev` och `image-integrity` (försegling och kontroll) gav inga otillåtna symlänkar. Alla lokala importer och lästa filer finns, och `nodemailer` och `pdf-lib` löses upp.

Gatens signeringsscope inne i `packages-prebuilt` simulerades med signerade fixturepaket (A29). Hela releaseacceptansen kan inte simuleras fullt ut, eftersom den kräver verklig evidens.

## §7 – testresultat

| Svit | Resultat |
|---|---|
| Node, `node --test scripts/*.test.mjs` | PASS 130/130 |
| Go: guard, release-sign, agents/windows/go (vet och test), `GOOS=windows` vet och build, guard `GOOS=windows` vet | PASS |
| Go: agents/go med `alt.mod` (go1.24.7; avvikelse mot 1.27.5) | PASS |
| Python: release-verify, release-gate, home-build, home-online, home-enrollment, local-guard-policy, reproducible-build, ci-migration, ci-workflow, windows-task-policy, docker-build-sim | PASS (11/11) |
| check-shared-sources, check-git-files, check-ps-structure | PASS |
| Chroot-installation och chroot-migrering från 3.2.3 (`unshare -Ur`) | PASS |
| Verklig migreringskontroll mot pinnad 3.2.3 (`ci-migration-test.py --baseline`) | PASS, baseline `5e1ea256…b715` |
| Byggkedjan, simulering (A30) och slutsteget, simulering (A31) | PASS (simulering, inte Docker-bygge) |
| `docker compose config -q` | PASS med de obligatoriska variablerna satta; utan dem nekar compose, som avsett |
| `npm audit` (alla och `--omit=dev`) | PASS, 0 sårbarheter |
| Docker-bygge, CI, PowerShell, native-matrisen, registry, govulncheck, Go 1.27.5, buildx med provenance och Trivy | BLOCKED |
| Produktionssignering | NOT APPLICABLE (avsiktligt ingen ägarnyckel) |

Inget krav har sänkts och inget test har hoppats över för att få grönt resultat.

## §8 – leverans

`patchplan-home-3.3.0-dev-crossreview-final-EJ-RELEASEGODKAND.zip` innehåller ett Git-redo förråd med hela historiken och logiska commits, plus `SHA256SUMS`. Före packning kontrollerades en ren klon: inga privata nycklar, lösenord, token, databaser, `.env`, `node_modules` eller `alt.mod` finns med.

**Status: UTVECKLINGSKANDIDAT – EJ RELEASEGODKÄND.** `scripts/release-gate.py` nekar 3.3.0, och det är avsiktligt. Native-evidens, Docker-bygge, digest-pinning, release-bygge med provenance och skanning samt signering med ägarens nyckel saknas.
