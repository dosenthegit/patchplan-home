# Patchplan Home 3.3.0 – svar på korsgranskningen K-01–K-09

**Status: UTVECKLINGSKANDIDAT – EJ RELEASEGODKÄND.** Patchplan Home 3.2.3 är fortfarande officiell baseline.

Underlag:

- Utgångspunkt: `patchplan-home-3.3.0-dev-EJ-RELEASEGODKAND.zip`, SHA256 `f2d50f815546ad79a7d8a2f5f36d5b9395a3b5bb4ce1095d0ef48b337f29b979`, commit `6fdfe66`.
- Uppdrag: ChatGPT:s åtgärdsuppdrag efter korsgranskningen.

Ramar som har hållits:

- Endast Home, utan Enterprise-kod.
- Server 3.3.0, agent, paket och Guard 3.2.0, agent-API 1.
- Inga nya produktfunktioner.
- Ingen publicering, ingen produktionssignering och ingen ny baseline.

Varje fynd verifierades mot källkoden innan något ändrades. Radnummer avser HEAD i leveransen. Testresultat (PASS, FAIL, BLOCKED, NOT APPLICABLE) avser denna arbetsmiljö, se `TEST-MATRIX.md`. Chroot, mockar, statisk analys och korskompilering redovisas aldrig som native-tester.

---

## K-01 – Release-gatens verifiering av testevidens (P0)

1. **Bekräftat.** `scripts/release-gate.py` i `6fdfe66` (rad 98–106) läste `windows-native.json` och `linux-native.json` och godtog dem så snart `result == "PASS"` och `version` stämde. Det fanns ingen koppling till commit, plattform, testfall, artefakter eller någon förtroendekedja.
2. **Grundorsak.** Evidensformatet var en platshållare. Native-acceptansen var tänkt att definieras senare och fick därför aldrig något schema eller någon förtroendemodell.
3. **Prioritet:** P0.
4. **Åtgärd.**
   - Versionshanterade krav i `release/acceptance-requirements.json`:
     - 12 plattformar: Debian 12 och 13, Ubuntu 24.04 för amd64 och för arm64, Rocky, Fedora, Alpine, openSUSE Leap, Windows 11, Windows Server 2022 och 2025 samt `server-image`;
     - obligatoriska testfall per plattform;
     - godtagna miljöer per familj. För Linux och Windows gäller bara `vm` och `physical`.
   - Evidensschemat `patchplan-home-acceptance-evidence-v1` innehåller:
     - server-, agent- och Guard-version samt API;
     - fullständig commit och SHA-256 för releaseindexet;
     - CI- eller manuell källa;
     - byggmiljö och verktygsversioner;
     - OS och version (mönster), arkitektur och miljö;
     - tidpunkter;
     - SHA-256 för de testade artefakterna;
     - testfall med individuella ID:n, resultat, logg och logghash;
     - för `server-image` även image-digest och de upplösta basbildsdigests.
   - **Förtroendemodell** (`docs/RELEASE-ACCEPTANCE.md`):
     - Varje dokument ska vara signerat med en separat acceptansnyckel (Ed25519, pinnad med `--evidence-pubkey`). Den måste skilja sig från releasenyckeln.
     - För CI-evidens krävs ett GitHub artifact attestation-paket som ägaren verifierar med `gh attestation verify` innan dokumentet signeras.
     - Manuell native-evidens granskas av ägaren före signering.
     - Varje logg måste innehålla commiten, test-ID:t och `RESULT PASS`, och den måste stämma med sin hash.
   - Gaten kräver dessutom att den körs från en ren checkout av exakt `--git-commit`.
   - Syntetiska fixtures (`scripts/acceptance_fixture.py`) har `synthetic: true` och nekas alltid. De skapas bara i temporära kataloger och signeras med engångsnycklar.
   - Verktyget `scripts/acceptance-evidence.py` spelar in testkörningar och sammanställer dokument. Det signerar aldrig och hittar aldrig på resultat.
5. **Filer och rader.**
   - `scripts/release-gate.py:262` (`verify_evidence`), `:384` (`clean_checkout`) och `main`.
   - `release/acceptance-requirements.json`.
   - `scripts/acceptance_fixture.py`, `scripts/acceptance-evidence.py`.
   - `docs/RELEASE-ACCEPTANCE.md`.
6. **Regressionstester.** `scripts/release-gate.test.py` (`evidence_tests`). Gaten ska neka:
   - minimal JSON med version och PASS;
   - fel commit;
   - fel server-, agent-, Guard- eller API-version;
   - fel releaseindex;
   - saknad plattform, även arm64;
   - saknat obligatoriskt testfall;
   - dubbla och okända test-ID:n;
   - resultaten BLOCKED, SKIPPED, FAIL och NOT_APPLICABLE;
   - fel artefakthash och otestad artefakt;
   - fel arkitektur eller OS-version;
   - container som påstådd native-miljö;
   - CI-evidens utan attestation och ändrad attestation;
   - fel basbildsdigests;
   - framtida tidpunkter och testtid utanför perioden;
   - saknade verktygsversioner;
   - manipulerat dokument, ändrad logg och logg utan bindning;
   - främmande nyckel (ingen förtroendekedja);
   - releasenyckeln använd som acceptansnyckel;
   - okänd plattform;
   - syntetisk evidens.

   Dessutom ska positiva fall godtas: dokument från inspelningsverktyget godtas, och ett misslyckat kommando förblir FAIL. Hela CLI-vägen ger PASS endast när alla villkor är uppfyllda.
7. **Faktiskt resultat.** PASS. Från en ren checkout (efter `5f0143a`) passerade den kompletta syntetiska CLI-vägen. Med lokala ändringar nekar gaten, korrekt, enbart på grund av `uncommitted changes`. I docker-bygget, där det inte finns någon `.git`, nekar den på grund av att commiten inte kan kontrolleras.
8. **Kvarvarande risker.**
   - Gaten kan inte själv verifiera Sigstore offline. Det steget vilar på ägarens signatur efter `gh attestation verify`.
   - Förtroendet vilar på att acceptansnyckeln hanteras korrekt.
9. **Avvikelser.**
   - Plattformen `ubuntu-24.04-arm64` lades till som krav, eftersom linux-arm64 distribueras (spec K-06: arkitekturer som faktiskt stöds).
   - Det gamla argumentet `--native-evidence` ersattes av `--evidence` och `--evidence-pubkey`.
10. **Commit:** `5f0143a`, plus `6d3da93` (inspelningsverktyget och dess test).

## K-02 – CI ignorerade misslyckad migrering (P0)

1. **Bekräftat.** I `.github/workflows/ci.yml` (`6fdfe66`, rad 35–38) ledde kedjan `curl … && sha256sum -c … && … test.py || echo "::warning::…"` till att ett genomfört men misslyckat migreringstest blev en varning. SHA-256 kom dessutom från en CI-variabel.
2. **Grundorsak.** Ett saknat underlag (variabeln inte satt) och ett misslyckat test hanterades i samma `||`-gren.
3. **Prioritet:** P0.
4. **Åtgärd.**
   - Ny körare `scripts/ci-migration-test.py` med exitkoderna:
     - 0 PASS;
     - 1 FAIL (testet körde och misslyckades, avbröts av en signal eller överskred tidsgränsen);
     - 2 BLOCKED (inget eller ohämtbart underlag);
     - 3 FAIL (baselinens SHA-256 avviker).
   - Körarens resultatfil skrivs alltid. PASS kräver också att migreringsvarianten faktiskt kördes.
   - Baselinens SHA-256 pinnas i repot (`release/baseline-3.2.3.json`), inte i en CI-variabel. Arkivet måste vara Home-källa version 3.2.3.
   - Eget CI-jobb `migration-323` utan någon maskering. Jobbet `release-readiness` har `needs: [linux, migration-323, windows]` och kontrollerar att migreringen gav PASS för samma commit innan CI-evidensen attesteras.
   - Granskning av felmaskering: `.github/workflows/ci.yml`, `Dockerfile` och skript. Python-loopen i CI har nu `set -e`. Den enda kvarvarande `||` utanför tester är `agents/linux/install.sh:47` (`systemctl is-enabled … 2>/dev/null ||`). Den är en legitim existenskontroll av en gammal unit och döljer inget testresultat.
   - Testmarkörerna i Dockerfile skapas bara efter lyckade sviter (`|| { cat log; exit 1; }`).
   - Dokumentationen `cp … 2>/dev/null` i MIGRATION-ROLLBACK togs bort (K-09).
5. **Filer och rader.** `scripts/ci-migration-test.py:49`, `release/baseline-3.2.3.json`, `.github/workflows/ci.yml:40` (migration-323), `:84` (release-readiness), `Dockerfile` (testloopen).
6. **Regressionstester.** `scripts/ci-migration.test.py`:
   1. korrekt baseline och lyckat test ger PASS;
   2. saknad baseline (inget argument, saknad fil eller http-URL) ger BLOCKED;
   3. manipulerad baseline ger FAIL (3);
   4. misslyckat test ger FAIL;
   5. oväntat avbrott (SIGKILL eller tidsgräns) ger FAIL.

   Dessutom ger exit 0 utan migreringsvariant FAIL. Testet kontrollerar också statiskt att workflowen saknar maskering och att beroendet finns.
7. **Faktiskt resultat.** PASS. Därtill en verklig körning mot den pinnade 3.2.3-baselinen, i chroot med user namespace: `MIGRATION 3.2.3: PASS`. Chroot är inte native. CI-jobbet har inte körts (BLOCKED, ingen runner).
8. **Kvarvarande risker.** CI blir rött tills variabeln `PATCHPLAN_HOME_323_ZIP_URL` är satt. Det är avsiktligt, eftersom saknat underlag ska blockera.
9. **Avvikelser.** Inga.
10. **Commit:** `dd1103a`.

## K-03 – Digest-kontroll av Docker-images (P1)

1. **Bekräftat.** I `release-gate.py` (`6fdfe66`, rad 92–96) hoppades rader över om referensen började med `build`, `test-`, `go-agent`, `trivy` eller `packages-`, och referenser med `${` hoppades alltid över. Därmed passerade till exempel `buildpack-deps:latest`, `trivy-evil/image` och `packages-${X}`. Längden på digesten kontrollerades inte. `COPY --from` och `RUN --mount` kontrollerades inte.
2. **Grundorsak.** Textmatchning i stället för tolkning av byggstegen.
3. **Prioritet:** P1.
4. **Åtgärd.**
   - `check_dockerfile` tolkar Dockerfile:n: radfortsättningar, globala `ARG`, `FROM --platform=`, namngivna och numrerade steg (en referens måste avse ett *tidigare* steg) och `scratch`.
   - Externa referenser i `FROM`, `COPY`/`ADD --from`, `RUN --mount=…from=` och `# syntax=` måste ha `@sha256:` följt av exakt 64 små hex-tecken.
   - Gaten nekar:
     - variabler som inte kan lösas upp;
     - build arguments i image-referenser utan allowlist (`# release-gate: arg NAMN=a|b`). Varje tillåtet värde prövas;
     - `ADD` från en URL;
     - `ONBUILD`;
     - flaggor utom `--platform`.
   - Dockerfile:n har en allowlist för `PATCHPLAN_PACKAGES=build|prebuilt` och ett nytt steg, `build-args`, som stoppar bygget för andra värden. Slutimagen kräver dess markör.
   - Bygg- och skanningsevidensen (`server-image`) måste ange de upplösta basbildsdigests, och gaten jämför dem med de pinnade referenserna.
   - Uppdateringsrutinen är dokumenterad i Dockerfile:n och i `docs/RELEASE-ACCEPTANCE.md`.
5. **Filer och rader.** `scripts/release-gate.py:172` (`check_dockerfile`), `Dockerfile:25` (allowlist), `:28` (`build-args`), `docs/RELEASE-ACCEPTANCE.md` (avsnitt 3), `.dockerignore`.
6. **Regressionstester.** `dockerfile_tests`:
   - giltig digest;
   - för kort, för lång, versaler, ogiltiga tecken och fel algoritm;
   - extern image utan digest;
   - falska interna steg (`buildpack-deps`, `trivy-evil`, steg som definieras senare);
   - ARG som ger en opinnad image;
   - överskrivning genom build argument (`build|evil`);
   - en ARG som inte går att lösa upp;
   - giltig stegreferens, numrerad stegreferens och `scratch`;
   - `--platform`;
   - extern `COPY --from` utan och med digest;
   - `RUN --mount from`;
   - `# syntax`;
   - `ADD` från URL;
   - `ONBUILD`;
   - ogiltig flagga.
7. **Faktiskt resultat.** Testerna gav PASS. Repots Dockerfile nekas fortfarande, korrekt, för fyra opinnade basbilder.
8. **Kvarvarande risker.** Registry-åtkomst saknas (`registry-1.docker.io` och `ghcr.io` nekas av proxyn), så verkliga digests kunde inte hämtas och har **inte** hittats på (BLOCKED). Externa byggkontexter (`--build-context`) är CLI-argument som gaten inte ser. De ska inte användas och redovisas i bygg-evidensen.
9. **Avvikelser.** Basbilderna är inte pinnade (BLOCKED, se ovan).
10. **Commit:** `5f0143a`.

## K-04 – Windows avbröt pågående paketmutation (P0)

1. **Bekräftat.** `agents/windows/Install-Runner.ps1:259` och `packaging/Windows-Deployment.ps1:59` (`6fdfe66`) gav `-ExecutionTimeLimit (New-TimeSpan -Hours 12)`. Det redovisades redan som risk R-W1/R-05 men åtgärdades inte. Övriga mekanismer granskades:
   - Go-motorns execute-worker har ingen timeout (`runner_windows.go`, `if operation != "execute"`).
   - WinGet-uppgraderingar har ingen timeout (`$timeout = -1`). Bara läsande hjälpare har timeout och kan dödas: Guard-anropet efter 15 s, export och inventering efter 35 s, curl efter 35 s.
   - Inga `Stop-ScheduledTask`, `taskkill` eller `Stop-Process` finns.
   - Uppgradering, repair, rollback och avinstallation vägrar när `executor.lock` hålls eller MSI-aktivitet pågår.
2. **Grundorsak.** Standardvärdet från Task Scheduler-mallen behölls. Befintliga uppgifter ändrades aldrig vid uppgradering, eftersom bara deras action uppdaterades.
3. **Prioritet:** P0.
4. **Åtgärd.**
   - `New-HomeTaskSettings` används för alla nya uppgifter: `ExecutionTimeLimit` `[TimeSpan]::Zero` (PT0S, ingen gräns), `MultipleInstances IgnoreNew`, `DontStopIfGoingOnBatteries`, `DontStopOnIdleEnd`.
   - `Set-HomeTaskSettings` normaliserar befintliga uppgifter. Den bevarar `Enabled`, vägrar om uppgiften körs (`PPH_TASK_BUSY`) och kontrollerar att ändringen faktiskt tillämpades (`PPH_TASK_SETTINGS`). Den anropas från:
     - Install-Runner vid uppdatering;
     - Setup vid resume;
     - Maint-Windows vid repair;
     - Upgrade-Windows efter lyckat filbyte, medan uppgiften fortfarande är inaktiverad.
   - `Maint-Windows -Operation Status` varnar för en kvarvarande gräns.
   - Journal, executor.lock, MSI-kontroll, OUTCOME_UNKNOWN och lokal spärr är oförändrade. En deadline hindrar fortfarande bara start.
5. **Filer och rader.** `packaging/Windows-Deployment.ps1:57` (`New-HomeTaskSettings`), `:66` (`Set-HomeTaskSettings`), `agents/windows/Install-Runner.ps1:257`, `packaging/Setup.ps1:155`, `packaging/Maint-Windows.ps1:162`, `packaging/Upgrade-Windows.ps1:250`, `docs/SECURITY-MODEL.md`.
6. **Regressionstester.**
   - `scripts/windows-task-policy.test.py` (statisk):
     - ingen ändlig gräns någonstans;
     - inställningar skapas bara på ett ställe;
     - normalisering på alla vägar;
     - ingen stop- eller kill-mekanism;
     - execute och WinGet-uppgradering utan timeout;
     - upgrade, repair, rollback och uninstall vägrar under mutation.
   - `scripts/windows-task-policy.test.ps1` (PowerShell med stubbade cmdlets):
     - nyinstallation;
     - uppgradering av en gammal uppgift som är aktiverad respektive inaktiverad;
     - redan korrekt uppgift skrivs inte om;
     - körande uppgift rörs inte;
     - ändring som inte tillämpas ger fel.
   - Go: `TestLongRunningInstallIsNeverCancelledByDeadline`, där installationen överskrider både startfönstret och 12 timmar. Dessutom de befintliga Go-testerna för avbruten agent (`TestInterruptedInstallIsUnknownWithHoldAndNeverRepeated`), övergivet claiming (`TestClaimAndResultCanBeRetriedWithoutInstallingTwice` med CLAIM_ABANDONED), okänt resultat (`TestExecuteFailureIsUnknownWithHold`), aktiv executor (`TestActiveExecutorIsObservedNotFinalised`) och omstart (`TestRestartUsesBootCounterAndMonotonicUptime`).
   - Native-scenarierna finns i ACCEPTANCE-TEST-PLAN.md: lång installation, samtidiga starter, uppgradering och avinstallation under mutation, avbruten process och omstart.
7. **Faktiskt resultat.**
   - Det statiska testet och Go-testet: PASS.
   - Korskompilering och `GOOS=windows go vet`: PASS, men inte native.
   - PowerShell-testet: BLOCKED (ingen PowerShell eller Windows). Det körs i CI:s Windows-jobb, som inte har körts.
   - Native Windows-scenarier: BLOCKED.
8. **Kvarvarande risker.**
   - En process som verkligen hänger blockerar kanalen tills administratören ingriper. Det är avsiktligt: den syns som utebliven kontakt eller som spärr och betraktas aldrig som lyckad.
   - Att `Set-ScheduledTask -Settings` bevarar triggers och principal på alla Windows-versioner måste verifieras native.
9. **Avvikelser.** Inga.
10. **Commit:** `f0768b2`.

## K-05 – Dokumentationen för release-gaten (P1)

1. **Bekräftat.**
   - `MIGRATION-ROLLBACK.md` 2.3 visade gate-kommandot utan `--dockerfile`, vilket alltid ger fel, och med det gamla evidensformatet.
   - Shell-blocken innehöll platshållare som inte var giltig syntax.
   - Ett PowerShell-kommando stod i ett bash-block.
   - Säkerhetskopieringen använde `2>/dev/null`.
   - README visade samma ofullständiga gate-användning.
2. **Grundorsak.** Dokumentationen skrevs före den slutliga CLI:n och kontrollerades aldrig mot den.
3. **Prioritet:** P1.
4. **Åtgärd.**
   - Alla gate-kommandon motsvarar CLI:n, både signeringskontrollen och den fullständiga acceptansen med `--dockerfile`, `--evidence`, `--evidence-pubkey` och `--git-commit`.
   - Skillnaden mellan signeringskontroll och releaseacceptans är beskriven, liksom hur native-evidens genereras och verifieras och hur digest-pinning och artefaktverifiering fungerar.
   - Rotationsexemplet är verifierat med verktyget.
   - Nyckelrollerna release och acceptans är dokumenterade.
   - Alla bash-block i MIGRATION-ROLLBACK har kontrollerats med `bash -n`.
   - Dokumentationen säger konsekvent EJ RELEASEGODKÄND och att 3.2.3 är baseline.
5. **Filer.** `README.md` (Signerade agentpaket, Verifiering), `MIGRATION-ROLLBACK.md` (2.1–2.6, 3, 6.2), `docs/RELEASE-ACCEPTANCE.md` (ny), `docs/COMPATIBILITY.md`, `docs/SECURITY-MODEL.md`, `ACCEPTANCE-TEST-PLAN.md` (ny), `TEST-MATRIX.md`, `IMPLEMENTATION-REPORT.md` (hänvisning).
6. **Regressionstester.** `bash -n` på alla bash-block (inga fel). Rotationsexemplet kördes med release-sign: signerat och verifierat. Gate-kommandona i dokumentationen är desamma som i `release-gate.test.py`.
7. **Faktiskt resultat.** PASS (kontrollerna ovan).
8. **Kvarvarande risker.** Kommandon som kräver Docker, registry eller Windows har inte körts här (BLOCKED).
9. **Avvikelser.** Inga.
10. **Commit:** `fe224cf`, plus `6d3da93` (ACCEPTANCE-TEST-PLAN.md) och leveranscommiten (TEST-MATRIX, status).

## K-06 – Fullständiga releaseartefakter (P1)

1. **Bekräftat.**
   - `verify_index` (`6fdfe66`, rad 272–283) godtog ett korrekt signerat index som saknade paket eller launchers. Dubbla poster skrev tyst över varandra i en dict, och okända fält, ordning och version kontrollerades inte.
   - Ett korrekt signerat paket utan `maint-linux.py`, Guard eller verifierare godtogs av alla verifierare: Python, Go och PowerShell.
   - Gaten kontrollerade inte metadatafilerna eller oväntade filer.
2. **Grundorsak.** Ingen gemensam definition av vad en komplett release är. Signaturkontrollen fick ersätta en semantisk kontroll.
3. **Prioritet:** P1.
4. **Åtgärd.**
   - `packaging/release-contents.json` (schema `patchplan-home-release-contents-v1`) definierar mål, paketnamn, launchers, metadata och exakt fillista per plattform.
   - Definitionen kopieras ordagrant till Guard (go:embed), Python- och PowerShell-verifieraren, och servern läser den. `check-shared-sources.py` kontrollerar att kopiorna är identiska.
   - Installerade verifierare (launcher, `setup.sh`, maint, Guard, ReleaseVerify.ps1) nekar signerade paket som saknar en obligatorisk fil.
   - Indexet kontrolleras med exakta fält, giltig version, strikt sorterade och unika poster (även skiftlägesokänsligt), rimliga storlekar och hashar och den kompletta artefaktmängden. Servern kräver dessutom kanonisk JSON, vilket också utesluter dubbla nycklar.
   - Gaten kräver dessutom:
     - exakt mängd filer;
     - inga oväntade filer och inga skiftlägeskollisioner;
     - att metadata, `SHA256SUMS`, `INSTALL-SHA256SUMS` och `RELEASE-TRUST.txt` stämmer med indexet;
     - att paketens interna manifest har indexets version, package.json:s komponentversioner, rätt mål enligt filnamnet och exakt fillista.
5. **Filer och rader.**
   - `packaging/release-contents.json`, `guard/release-contents.json`.
   - `packaging/release_verify.py:250`, `:282`, `:298`.
   - `guard/release.go:80`, `:354`.
   - `packaging/ReleaseVerify.ps1:25`, `:240`.
   - `packaging/Maint-Windows.ps1:261`.
   - `home-packages.mjs:10`, `:44`.
   - `scripts/release-gate.py:58` (`verify_release_set`), `:102` (`verify_packages`).
   - `scripts/check-shared-sources.py`, `Dockerfile` (COPY av definitionen).
6. **Regressionstester.**
   - Python (`release-verify.test.py`):
     - ofullständiga paket för Linux och Windows;
     - runtime för fel arkitektur;
     - index som är ofullständigt eller saknar launcher;
     - dubblett och skiftlägeskollision;
     - fel ordning och okänt fält;
     - fel edition;
     - otillåten sökväg;
     - storlek 0 och för stor storlek;
     - annan release;
     - extra fil (godtas av installerade verktyg, nekas av gaten);
     - dubbel JSON-nyckel.
   - Go (`hardening_test.go`): ofullständigt Linux- respektive Windows-paket och komplett Windows-paket.
   - Launcher (`home-online.test.py`): signerat men ofullständigt paket nekas.
   - Server (`home-package.test.mjs`): dubbla poster, dubbla och okända nycklar, icke-kanonisk JSON och ofullständigt index.
   - Gate (`release_set_tests`), alla med giltig ägarsignatur:
     - ofullständigt index och saknad launcher;
     - oväntad fil och skiftlägeskollision;
     - saknad metadata;
     - SUMS och trust-blad som inte stämmer;
     - manipulerat paket;
     - index som inte stämmer med paketets manifest (arm64-posten är amd64-paketet);
     - extra och saknad paketfil;
     - paket från annan release;
     - dubblettpost och dubbel nyckel;
     - fel edition.
7. **Faktiskt resultat.** PASS: Python, Go, Node och gate. PowerShell-delen är strukturkontrollerad men inte körd (BLOCKED).
8. **Kvarvarande risker.** Installerade verktyg kräver minimimängden, inte exakt mängd, så att en senare release kan lägga till filer. Det redovisas som ett medvetet beslut. Gaten kräver exakt mängd vid release.
9. **Avvikelser.** Se punkt 8.
10. **Commit:** `d26da1c` (verifierare) och `5f0143a` (gate).

## K-07 – Trivys diskförbrukning

1. **Bekräftat.** Rapportstorleken kontrollerades först efter att Trivy hade skrivit hela filen. Gränsen var indirekt (20 000 paket, 8 MiB evidens, 4 minuter).
2. **Grundorsak.** Trivys stdout gick direkt till en fil.
3. **Prioritet:** P2.
4. **Åtgärd.**
   - Stdout går via en pipe och räknas.
   - Skannern stoppas så snart gränsen (128 MiB) passeras eller en skrivning misslyckas, till exempel med ENOSPC.
   - Ingen byte utöver gränsen skrivs.
   - Diagnostiken anger att skanningen stoppades under skrivningen, och full disk ger ett eget meddelande.
   - Temporära kataloger tas bort i alla fall.
   - Fel ger `status: failed` och kastas inte vidare, så agentinventering och andra serverfunktioner påverkas inte.
   - Skannern läser bara; att stoppa den avbryter aldrig en paketoperation.
5. **Filer och rader.** `trivy-central.mjs:37` (`runScanner`), `scanFailure`.
6. **Regressionstester.** `scripts/trivy-limits.test.mjs`:
   - stor rapport (64 MiB mot gränsen 1 MiB) stoppas tidigt;
   - en normal rapport är komplett;
   - full disk diagnostiseras;
   - en misslyckad skanning ger ett resultat i stället för ett undantag och städar arbetskatalogen.
7. **Faktiskt resultat.** PASS (3/3).
8. **Kvarvarande risker.** Trivys egen databascache växer utanför rapporten; den begränsas av volymen. Belastningstest är BLOCKED.
9. **Avvikelser.** Inga.
10. **Commit:** `a5496be`.

## K-08 – Känsliga uppgifter i inloggningsloggar

1. **Bekräftat.** `home-login.mjs:163–180` loggade det inskickade användarnamnet (upp till 64 tecken) i containerloggen. `server.mjs:60` använde det som aktör i `security_audit`.
2. **Grundorsak.** Användarnamnet behandlades som ofarlig data.
3. **Prioritet:** P2.
4. **Åtgärd.**
   - Loggar och audit-tabellen anger kontot bara om det är det konfigurerade kontot.
   - Andra värden blir `userHash`, en HMAC-SHA256 med en slumpnyckel per serverstart som aldrig sparas, avkortad till 16 hex-tecken. Det går att korrelera försök inom en körning men inte att få fram texten.
   - Audit-aktören blir `unknown-user:<hash>`.
   - Begränsningen per källa och konto fungerar som tidigare.
5. **Filer och rader.** `home-login.mjs:129` (`userLabel`), `server.mjs:60`.
6. **Regressionstester.** I `login-limits.test.mjs`:
   - ett lösenord som skrivs i användarfältet syns inte i någon händelse;
   - upprepade försök får samma hash;
   - det konfigurerade kontot loggas;
   - blockeringen per källa gäller fortfarande.
7. **Faktiskt resultat.** PASS (5/5).
8. **Kvarvarande risker.** Inga kända.
9. **Avvikelser.** Inga.
10. **Commit:** `687adef`.

## K-09 – Säker återställning av servervolym

1. **Bekräftat.** `MIGRATION-ROLLBACK.md` 6.2 körde `rm -rf ./*` i den aktiva volymen. Det lämnade dolda filer kvar, raderade utan att verifiera och kunde träffa fel volym. Säkerhetskopieringen använde dessutom `2>/dev/null` och en opinnad `busybox`-image.
2. **Grundorsak.** Ett förenklat exempel.
3. **Prioritet:** P2.
4. **Åtgärd.**
   - **Säkerhetskopiering:**
     - volymen identifieras via compose-projektet och kontrolleras med etiketter;
     - befintlig 3.2.3-image används utan nät;
     - SHA-256-fil skapas och databasen kontrolleras i arkivet;
     - inga dolda fel.
   - **Rollback:**
     - arkivets hash och innehåll verifieras först;
     - återställning sker till en **ny tom volym** (kontrollerad som tom);
     - SQLite-integriteten kontrolleras där;
     - 3.3.0 stoppas utan `-v`;
     - 3.2.3 startas mot den nya volymen via en lokal override-fil;
     - den gamla volymen behålls tills allt har verifierats, och den tas bara bort på uttryckligt beslut.
   - Konsekvenserna för agenttoken (inklusive token som återkallats efter säkerhetskopian), lokala spärrar och redan migrerade agenter är dokumenterade.
5. **Filer och rader.** `MIGRATION-ROLLBACK.md:115` (säkerhetskopia), `:218` (6.2 Server).
6. **Regressionstester.** `bash -n` på alla block.
7. **Faktiskt resultat.** PASS (syntax). Körning mot Docker: BLOCKED (ingen daemon).
8. **Kvarvarande risker.** Proceduren är inte körd mot en riktig Docker-värd och ingår i ACCEPTANCE-TEST-PLAN (`backup-restore-during-job`).
9. **Avvikelser.** Inga.
10. **Commit:** `f915374`.

---

## Skydd mot regressioner

Efter alla ändringar kördes följande:

- Node: 130/130.
- Go: guard, release-sign, Windows-motorn (även `GOOS=windows vet` och korskompilering) och Linux-agenten (alt.mod med Go 1.24.7, avvikelse redovisad).
- Python: release-verify, release-gate, home-build, home-online, home-enrollment, local-guard-policy, reproducible-build, ci-migration och windows-task-policy.
- Kontrollskripten check-shared-sources, check-ps-structure (22 filer) och check-git-files.
- Chroot-installationen (6 avsnitt).
- Den verkliga migreringskontrollen mot 3.2.3, i chroot.
- `docker compose config` för tre varianter.
- `npm audit` med 0 sårbarheter.

Allt gav PASS. Detaljer finns i `TEST-MATRIX.md`.

De funktioner som särskilt skulle skyddas täcks av befintliga och nya tester och är oförändrade i beteende: Ed25519, trust store, rotation, offline repair och avinstallation, transaktionell uppgradering, rollback, Guard-policy, token, journal, replay, spärrar, CLAIM_ABANDONED, OUTCOME_UNKNOWN, lateReport, inventering under spärr, inventory-only för äldre agenter, restore, allowlist, TLS och proxy, DST, rapporter och SMTP samt separationen från Enterprise.

## Slutstatus

**UTVECKLINGSKANDIDAT – EJ RELEASEGODKÄND.** Gaten nekar produktionsrelease. Det beror på opinnade basbilder, saknad signerad native- och byggevidens och att paketen inte är signerade med ägarens nyckel. Ingen säkerhetskontroll har sänkts, och ingen evidens har skapats för tester som inte har körts. Patchplan Home 3.2.3 förblir officiell baseline.
