# Patchplan Home – releaseacceptans och evidens (K-01, K-03, K-06, K-12, K-13)

Gäller endast Patchplan Home Edition. Dokumentet beskriver vad `scripts/release-gate.py` kräver innan en release får godkännas och hur evidensen tas fram och verifieras. **3.3.0 är fortfarande EJ RELEASEGODKÄND.** Native-evidens, Docker-bygget, digest-pinning och signering med ägarens nyckel saknas, och gaten nekar därför.

## 1. Två nivåer i gaten

| Nivå | Kommando | Vad den visar |
|---|---|---|
| Signeringskontroll | `release-gate.py <paket> --pubkey <releasenyckel> --scope signing` | Releaseuppsättningen är komplett och signerad (avsnitt 2). Den körs i image-bygget för förbyggda paket. **Ingen releaseacceptans.** |
| Fullständig releaseacceptans | `release-gate.py <paket> --pubkey <releasenyckel> --dockerfile Dockerfile --evidence <katalog> --evidence-pubkey <acceptansnyckel> --git-commit <40 hex>` | Allt i signeringskontrollen, och dessutom digest-pinning (avsnitt 3), signerad native- och byggevidens för varje obligatorisk plattform (avsnitt 4) och att gaten körs från en ren checkout av exakt den commit som evidensen gäller. |

Alla argument i den fullständiga nivån är obligatoriska. Om något saknas nekar gaten, och den kan inte ge ett godkännande utan evidens.

## 2. Komplett releaseuppsättning (K-06)

`packaging/release-contents.json` (schema `patchplan-home-release-contents-v1`) är den enda definitionen av en komplett Home-release:

- tre agentpaket: `patchplan-home-<version>-linux-amd64.zip`, `-linux-arm64.zip` och `-windows-amd64.zip`;
- två launchers: `-linux-install.py` och `-windows-install.ps1`;
- metadatafilerna `RELEASE-INDEX.json`, `RELEASE-INDEX.sig`, `RELEASE-STATUS`, `RELEASE-TRUST.txt`, `SHA256SUMS` och `INSTALL-SHA256SUMS`;
- en exakt fillista per plattform inne i varje paket. Där ingår Guard, agentens runtime, de lokala underhållsverktygen (`maint-linux.py`, `patchplan-home-maint` respektive `Maint-Windows.ps1`) och verifierarna.

Definitionen kopieras ordagrant till Guard (`guard/release-contents.json`, inbäddad med go:embed), till Python-verifieraren och till PowerShell-verifieraren. `scripts/check-shared-sources.py` kontrollerar att kopiorna är identiska. Servern läser filen direkt.

| Kontroll | Var |
|---|---|
| Ett signerat paket som saknar en obligatorisk fil nekas | Launcher (Python), `setup.sh`, maint, Guard `release-verify` (Go), `ReleaseVerify.ps1`, Windows-launchern |
| Releaseindexet har exakta fält, giltig version och strikt sorterade, unika poster (även skiftlägesokänsligt). Storlekar och hashar är rimliga. | Python, PowerShell (maint-nedladdning), servern (kanonisk JSON, inga dubbla nycklar) |
| Indexet listar varje obligatoriskt paket och varje launcher | Installerade verktyg: minimimängden, eftersom en senare release kan lägga till filer. Gaten: exakt mängd. |
| Paketen innehåller exakt den definierade fillistan, har indexets version och package.json:s komponentversioner och är byggda för målet i sitt namn | Gaten |
| Inga oväntade filer och inga namnkollisioner på skiftlägesokänsliga filsystem. `SHA256SUMS`, `INSTALL-SHA256SUMS` och `RELEASE-TRUST.txt` stämmer med indexet. | Gaten |

Installerade verifierare kräver minimimängden i stället för exakt mängd. Annars skulle en senare release som lägger till en fil inte kunna installeras av äldre verktyg. Den exakta kontrollen görs av gaten vid release.

## 3. Digest-pinning av basbilder (K-03)

Gaten tolkar Dockerfile:n som BuildKit gör (K-12): godtyckliga blanksteg och tabbar, instruktioner i valfritt skiftläge, radfortsättningar med kommentarer och tomma rader emellan, JSON-form för `COPY`/`ADD`, parserdirektiv, globala och lokala `ARG`, `FROM --platform=…`, namngivna och numrerade steg och `scratch`. Syntax som gaten inte kan tolka säkert nekas: okända flaggor, heredocs, andra escape-tecken än `\`, oläsbar JSON-form, oläsbara `--mount` och annoteringar, okända instruktioner och oavslutade radfortsättningar. Varje extern image måste vara pinnad med en fullständig digest (`namn[:tagg]@sha256:<64 små hex-tecken>`). Det gäller i:

- `FROM`;
- `COPY --from` och `ADD --from`;
- `RUN --mount=…from=`;
- parserdirektivet `# syntax=`.

Gaten nekar följande:

- en referens till ett steg som inte har definierats tidigare (också numrerade steg);
- `RUN --network` annat än `default`/`none` och `RUN --security` annat än `sandbox`;
- en variabel som inte kan lösas upp;
- en build argument i en image-referens utan allowlist (`# release-gate: arg NAMN=a|b`), eller med ett tillåtet värde som leder till en opinnad image;
- `ADD` från en URL;
- `ONBUILD`.

`PATCHPLAN_PACKAGES` är den enda tillåtna variabeln (värdena `build` och `prebuilt`). Steget `build-args` stoppar dessutom bygget för alla andra värden.

Så uppdateras en basbild:

1. Hämta digest för den granskade taggen: `docker buildx imagetools inspect <image:tag>`.
2. Ersätt referensen med `image:tag@sha256:…` i en commit.
3. Bygg två gånger och kontrollera reproducerbarheten (`scripts/reproducible-build.test.py`).
4. Lägg in de upplösta digests i evidensen för `server-image` (`build.baseImages`). Gaten kräver att de stämmer exakt med Dockerfile:n och med de digests som BuildKit faktiskt löste upp enligt byggets provenance (avsnitt 4.4).

Hitta aldrig på en digest. I 3.3.0-arbetsmiljön finns ingen registry-åtkomst, så basbilderna är fortfarande opinnade (BLOCKED).

## 4. Evidens (K-01)

### 4.1 Krav

`release/acceptance-requirements.json` (schema `patchplan-home-acceptance-requirements-v2`) listar de obligatoriska plattformarna och testfallen:

- Debian 12 och 13, Ubuntu 24.04 (amd64 och arm64), Rocky Linux, Fedora, Alpine Linux och openSUSE Leap;
- Windows 11, Windows Server 2022 och Windows Server 2025;
- `server-image`, som omfattar Docker-bygge, CVE-skanning, reproducerbart bygge, CI för Linux och Windows, Synology-proxy, nekad direktåtkomst till backend, backup och restore under jobb samt webbläsartest.

Linux- och Windows-plattformar måste testas i `vm` eller `physical`. Korskompilering, mockar, chroot och containrar räknas inte som native.

Arm64-kravet följer av att ett linux-arm64-paket distribueras.

### 4.2 Dokumentformat

Evidenskatalogen innehåller följande:

```
<plattform>.json            kanonisk JSON (sorterade nycklar, inga mellanslag), schema patchplan-home-acceptance-evidence-v2
<plattform>.json.sig        base64 Ed25519-signatur över exakt dessa byte, gjord med acceptansnyckeln
logs/<plattform>/<test>.log rålogg för varje testfall
attestations/<fil>          attestationspaket för CI-evidens
build/<fil>.json            server-image: buildx --metadata-file med BuildKit-provenance
image/<fil>.json            server-image: OCI-manifestet och, om ett sådant skickades, OCI-indexet (råa byte)
scan/<fil>.json             server-image: Trivy-rapporten (JSON) för exakt den godkända imagen
```

Evidens i det gamla schemat `patchplan-home-acceptance-evidence-v1` nekas uttryckligen med meddelandet att den ska spelas in på nytt. Den godtas aldrig tyst.

Fälten i dokumentet:

| Fält | Innehåll |
|---|---|
| `synthetic` | Måste vara `false`. Syntetiska testfixtures (`scripts/acceptance_fixture.py`) har `true` och nekas alltid. |
| `release` | `serverVersion`, `agentVersion`, `guardVersion`, `apiVersion`, fullständig `gitCommit`, `releaseIndexSha256` (SHA-256 över `RELEASE-INDEX.json`) och `dockerfileSha256` (SHA-256 över Dockerfile i `gitCommit`) |
| `source` | `kind` (`ci`/`manual`), `id`, `url`, `operator`, `attestation` |
| `environment` | `builder` och `tools` (verktyg och versioner) |
| `platform` | `id`, `os`, `osVersion` (måste matcha kravet), `arch`, `kind` |
| `build`, `image`, `scan` | Bara för `server-image` (annars `null`), se avsnitt 4.5 |
| `startedAt`, `finishedAt` | RFC 3339 i UTC. Inte i framtiden. |
| `artifacts` | `name` och `sha256` för de testade artefakterna. De måste finnas i indexet med samma hash och täcka plattformens paket och launcher. |
| `tests` | Per testfall: `id`, `result`, `log`, `logSha256`, `startedAt`, `finishedAt`. Varje obligatoriskt testfall ska finnas en gång med `PASS`. FAIL, BLOCKED, SKIPPED och NOT_APPLICABLE underkänns. Okända och dubbla identifierare nekas. |

Varje logg måste innehålla raderna `COMMIT <40 hex>`, `TEST <id>` och `RESULT PASS`, och den måste stämma med `logSha256`. Loggar för `server-image` måste dessutom ha raden `IMAGE <manifest- eller indexdigest>` för exakt den image som dokumentet godkänner. Loggar från ett tidigare eller annat bygge godtas därför inte.

### 4.3 Förtroendemodell

En självdeklarerad PASS-status räcker aldrig, och en CI-identifierare är inget bevis i sig. Gaten godtar bara evidens som är signerad med **acceptansnyckeln**:

- Acceptansnyckeln är en Ed25519-nyckel som är skild från releasenyckeln. Gaten nekar om de är samma.
- Ägaren förvarar den offline och pinnar den med `--evidence-pubkey`.
- Ägaren publicerar dess nyckel-ID tillsammans med release trust-bladet.

Ägaren signerar ett evidensdokument först efter att ha kontrollerat följande:

1. **CI-evidens** (`source.kind = ci`). CI-jobbet laddar upp resultatfiler och loggar som artefakter med en GitHub artifact attestation (`actions/attest-build-provenance`). Ägaren verifierar attestationen med `gh attestation verify <fil> --repo <ägare/repo>` och kontrollerar att den gäller rätt workflow, commit och artefakthash. Attestationspaketet läggs i `attestations/`, och gaten kontrollerar dess hash. Gaten kan inte själv verifiera Sigstore offline; den förlitar sig på ägarens signatur för det steget.
2. **Manuell native-evidens** (`source.kind = manual`). Testaren kör stegen i ACCEPTANCE-TEST-PLAN.md i en VM eller på fysisk maskin och lämnar dokumentet och loggarna. `operator` anger testaren. Ägaren granskar loggarna och kontrollerar att hashar, commit och testfall stämmer innan dokumentet signeras.

Själva signeringen görs med release-sign-verktyget och acceptansnyckeln:

```bash
~/release-sign sign ~/keys/patchplan-home-acceptance.pem < evidence/debian-12.json > evidence/debian-12.json.sig
```

Dokumentet måste vara kanoniskt, alltså sorterade nycklar, inga mellanslag och ingen avslutande radbrytning. Verktyget vägrar annars.

Om acceptansnyckeln komprometteras skapar ägaren en ny nyckel, publicerar det nya nyckel-ID:t och signerar om all evidens. Gamla signaturer godtas inte, eftersom gaten bara litar på nyckeln som anges i `--evidence-pubkey`.

### 4.4 Bindning commit → Dockerfile → bygge → image → skanning (K-13)

Gaten godkänner en server-image bara om hela kedjan finns i ett och samma signerade dokument och stämmer mot commit:en.

| Länk | Krav i gaten |
|---|---|
| Commit → Dockerfile | `--dockerfile` måste vara förrådets egen `Dockerfile` (ingen annan sökväg, ingen symlänk). Dess byte måste vara exakt blobben `git show <commit>:Dockerfile`. En Dockerfile som inte finns i commit:en nekas, och det gör även en ändring som inte är committad. Gaten kontrollerar pinning på de committade byten. |
| Dockerfile → evidens | Varje dokument har `release.dockerfileSha256`. `build.dockerfile` måste vara `Dockerfile` och `build.dockerfileSha256` måste vara commit:ens hash. `build.sourceTree` måste vara commit:ens git-träd. En ändrad Dockerfile eller ändrad källkod ger en ny commit, och evidens för den gamla nekas. |
| Byggkonfiguration | `build.buildArgs` måste vara exakt `PATCHPLAN_PACKAGES=prebuilt` och `PATCHPLAN_RELEASE_PUBKEY=<--pubkey>`, inga andra. `build.target` är `null` (sista steget) och `build.platform` är `linux/amd64`. `build.buildContexts` måste vara tomt: externa byggkontexter tillåts inte. |
| Byggets provenance | `build.metadata` pekar på `buildx --metadata-file`. Gaten kräver BuildKit-provenance (SLSA v0.2 eller v1) och kontrollerar att Dockerfile-namnet är `Dockerfile`, att källrevisionen är exakt commit:en (ingen `-dirty`), att build-argumenten är desamma som i evidensen, att inga `context:`/`input:`-parametrar eller extra lokala kontexter finns, att okända frontend-parametrar saknas och att de basbildsdigests som bygget löste upp är exakt de pinnade. |
| Bygge → image | `image.manifestDigest` (OCI-manifestet), `image.indexDigest` (OCI-indexet, eller `null`) och `image.imageId` (konfigurationsdigest, lokalt image-ID) är tre skilda värden. Gaten hashar `image.manifestFile` och kräver att hashen är `manifestDigest` och att manifestets `config.digest` är `imageId`. Finns ett index hashas `image.indexFile` till `indexDigest`, och indexet måste lista exakt detta manifest för `linux/amd64`. Byggmetadatans `containerimage.digest` måste vara indexdigesten (eller manifestdigesten utan index) och `containerimage.config.digest` måste vara image-ID:t. |
| Tagg | `image.ref` måste vara `<repo>@sha256:<digest>` med den godkända digesten. En tagg godkänns aldrig. Gatens PASS-utskrift anger den godkända manifestdigesten. |
| Image → skanning | `scan.target` måste sluta med `@<manifestDigest>`. Trivy-rapporten måste ha `ArtifactName` = `scan.target`, `Metadata.ImageID` = image-ID:t och manifestdigesten i `Metadata.RepoDigests`. Rapportens `CreatedAt` måste ligga inom evidensperioden. Varje CRITICAL-sårbarhet kräver ett skriftligt undantag (`scan.exceptions`, minst 20 tecken), och undantag för fynd som inte finns i rapporten nekas. |
| Bygge → tester | Varje `server-image`-logg har `IMAGE <digest>` för den godkända imagen. |

Använd `mode=max` eftersom gaten kräver build-argument i provenance. Ange aldrig hemligheter som build-argument. Skanningen måste innehålla en giltig, icke-tom Results-lista med minst ett OS-paketresultat; en giltig rapport utan sårbarheter accepteras.

Förfarande för ägaren (Docker med BuildKit och registry-åtkomst krävs, vilket saknas i 3.3.0-arbetsmiljön):

```bash
git checkout <commit> && git status --porcelain   # tomt
docker buildx build --platform linux/amd64 --provenance=mode=max \
  --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY="$RELEASE_PUBKEY" \
  --metadata-file evidence/build/server-image.metadata.json -t <registry>/patchplan-home:3.3.0 --push .
INDEX=$(jq -r '."containerimage.digest"' evidence/build/server-image.metadata.json)
docker buildx imagetools inspect --raw <registry>/patchplan-home@$INDEX > evidence/image/index.json
MANIFEST=<digest för linux/amd64 ur index.json>
docker buildx imagetools inspect --raw <registry>/patchplan-home@$MANIFEST > evidence/image/manifest.json
trivy image --format json -o evidence/scan/server-image.trivy.json <registry>/patchplan-home@$MANIFEST
python3 -I scripts/acceptance-evidence.py record --dir evidence --platform server-image --test <id> \
  --commit <commit> --image-metadata evidence/build/server-image.metadata.json -- <kommando>
python3 -I scripts/acceptance-evidence.py assemble --dir evidence --platform server-image ... \
  --build-metadata build/server-image.metadata.json --image-ref <registry>/patchplan-home@$MANIFEST \
  --image-manifest image/manifest.json --image-index image/index.json \
  --scan-report scan/server-image.trivy.json --scan-version <trivy-version> \
  --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY="$RELEASE_PUBKEY" \
  --base-image <ref>@sha256:<digest> ...
```

Med containerd-bildlagret visar `docker image inspect` manifest- eller indexdigesten som `Id`. Använd därför alltid `config.digest` ur manifestet som `imageId`; `assemble` gör det automatiskt.

Begränsning: tolkningen av buildx-metadata och provenance är testad mot syntetiska fixtures som följer den dokumenterade strukturen (SLSA v0.2 och v1). Den har inte körts mot ett verkligt buildx-bygge, eftersom arbetsmiljön saknar Docker-daemon och registry-åtkomst. Det första riktiga release-bygget kan visa att fältplaceringen skiljer sig. Då nekar gaten (fail closed), och kontrollen måste justeras och granskas. Den får inte tas bort.

### 4.5 Syntetiska fixtures

`scripts/acceptance_fixture.py` skapar evidens bara för regressionstester, inklusive syntetisk byggmetadata, OCI-manifest och -index och Trivy-rapport för `server-image`. Positiva CLI-tester körs från ett engångsförråd med en committad, pinnad fixture-Dockerfile. Dokumenten skapas i en temporär katalog och signeras med en engångsnyckel. De markeras `synthetic: true` med operatören `SYNTHETIC FIXTURE`, och varje logg börjar med `SYNTHETIC TEST FIXTURE - NOT A REAL TEST RUN`. Ingenting av detta committas, och gaten nekar `synthetic: true`.

## 5. Sammanfattning

Releaseacceptans kräver att alla punkter nedan gäller samtidigt:

- en signerad och komplett releaseuppsättning;
- pinnade basbilder;
- en ren checkout av exakt den commit som evidensen gäller, och dess egen committade Dockerfile;
- en server-image som är bunden till Dockerfile, byggkonfiguration, provenance, manifest, index, image-ID och skanning (avsnitt 4.4);
- signerad evidens med PASS för varje obligatoriskt testfall på varje obligatorisk plattform.

Om någon del saknas nekar gaten. Den har ingen undantagsflagga.
