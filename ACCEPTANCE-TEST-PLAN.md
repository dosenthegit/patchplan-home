# Patchplan Home 3.3.0 – acceptanstestplan

Planen gäller endast Patchplan Home Edition och är skriven för den oberoende verifieringen. Den beskriver hur all evidens som `scripts/release-gate.py` kräver tas fram. Förtroendemodellen och evidensformatet finns i `docs/RELEASE-ACCEPTANCE.md`, och listan över obligatoriska plattformar och testfall i `release/acceptance-requirements.json`.

**Status vid överlämning: UTVECKLINGSKANDIDAT – EJ RELEASEGODKÄND.** Patchplan Home 3.2.3 är officiell baseline. Ingen produktionsmiljö får användas. Testa bara i isolerade labbmiljöer.

## 1. Förutsättningar

| Krav | Detalj |
|---|---|
| Källkod | En ren checkout av den commit som ska accepteras (`RELEASE_COMMIT=$(git rev-parse HEAD)`, och `git status --porcelain` är tom). Alla loggar ska ange den här commiten. |
| Releasebyggare | En separat maskin med Docker (BuildKit), Go 1.27.5, Python ≥ 3.12, Node 26 och registry-åtkomst, plus release- och acceptansnyckeln (`MIGRATION-ROLLBACK.md` 2.1). |
| Paket | `release-packages/` byggd och signerad enligt `MIGRATION-ROLLBACK.md` 2.2. Signeringskontrollen (2.3) ska ge PASS innan några tester körs. |
| Baseline | Källarkivet för 3.2.3 med SHA-256 `5e1ea256ae025b4fd272b9ea52a722ad503bda9cf4bc6e49b8314e63ee38b715` (`release/baseline-3.2.3.json`). |
| Testserver | En Home 3.3.0-server byggd med `PATCHPLAN_PACKAGES=prebuilt` och pinnade basbilder, i ett isolerat labbnät med giltigt TLS-certifikat (egen labb-CA). |
| Synology | En DSM-enhet med reverse proxy i samma labbnät (för `server-image / synology-proxy`). |
| Linux-VM | Debian 12, Debian 13, Ubuntu 24.04 (amd64 och arm64), Rocky Linux 9 eller 10, Fedora, Alpine 3.x och openSUSE Leap 15.x eller 16.x, med ögonblicksbilder före varje destruktivt test. |
| Windows-VM | Windows 11 (23H2, 24H2 eller 25H2), Windows Server 2022 och Windows Server 2025, med Windows PowerShell 5.1, PowerShell 7 och WinGet där det stöds. |
| Verktyg för evidens | `scripts/acceptance-evidence.py` (record och assemble) och `release-sign` med acceptansnyckeln, för signering efter granskning. |

### Var testerna får köras

| Testslag | Miljö | Godtas som native |
|---|---|---|
| Agent på Linux och Windows: installation, patch, reboot, strömavbrott, full disk och migrering | **Riktig VM eller fysisk maskin** (`platform.kind`: `vm`/`physical`) | Ja |
| Docker-bygge, CVE-skanning, reproducerbart bygge och CI-sviter | Container, VM eller CI-runner (`server-image`) | Ja, för `server-image` |
| Synology-proxy, direktåtkomst till backend, backup och restore samt webbläsare | VM eller fysisk maskin med riktigt nät; servern körs i Docker | Ja, för `server-image` |
| Chroot, mockar, korskompilering och statisk analys (till exempel `home-setup-isolated.test.py`, `windows-task-policy.test.py`) | Utvecklingsmiljö | **Nej.** De är regressionstester och ingen acceptans. |

## 2. Inspelning av evidens

Kör varje testfall via inspelningsverktyget. Exitstatusen avgör resultatet för automatiska kommandon:

```bash
E=evidence; C=$RELEASE_COMMIT
python3 -I scripts/acceptance-evidence.py record --dir $E --platform debian-12 --test install-clean --commit $C -- <testkommando>
```

Manuella steg, till exempel strömavbrott, dokumenteras som observationer med alla relevanta utdrag, till exempel `patchplan-home-maint status`, `hold-status`, journalens innehåll och serverns status:

```bash
python3 -I scripts/acceptance-evidence.py record --dir $E --platform debian-12 --test power-loss --commit $C --observed PASS --notes notes.txt
```

Anteckna FAIL eller BLOCKED ärligt. Gaten underkänner allt som inte är PASS, och det är avsikten.

När en plattform är klar sammanställs dokumentet:

```bash
python3 -I scripts/acceptance-evidence.py assemble --dir $E --platform debian-12 --packages release-packages --commit $C \
  --source-kind manual --source-id lab-2027-01-debian-12 --operator "Namn Efternamn" \
  --os Debian --os-version 12.8 --arch amd64 --kind vm --builder lab-host-01 --tool python=3.12.8 --tool kernel=6.1.0-28
```

Ägaren av acceptansnyckeln granskar sedan loggarna och signerar:

```bash
~/release-sign sign ~/keys/patchplan-home-acceptance.pem < $E/debian-12.json > $E/debian-12.json.sig
```

## 3. Testfall per Linux-plattform

Testfallen gäller Debian 12, Debian 13, Ubuntu 24.04 (amd64 och arm64), Rocky, Fedora, Alpine och openSUSE Leap. Varje testfall ska ge PASS.

| Test-ID | Utförande | Förväntat resultat |
|---|---|---|
| `install-clean` | Jämför launcherns SHA-256 med trust-bladet, kör GUI-kommandot och etablera nyckel-ID. Välj Inventory och registrera med en engångskod. | Signaturen verifieras före körning och trust store skapas. Agenten rapporterar 3.2.0 och Guard 3.2.0. |
| `inventory` | Vänta på inventering och jämför med `apt list --upgradable`, `dnf check-update`, `zypper lu` respektive `apk version -l '<'`. | Samma uppdateringar visas i GUI:t. Trivy-status är satt. |
| `local-policy` | Konfigurera om till Managed och därefter Full lokalt. Försök höja behörigheten från servern. | Servern kan inte höja något. Guard nekar åtgärder utanför fönster och flaggor (koderna 12–17). |
| `patch-selected` | Schemalägg ett valt paket. | Bara det paketet uppdateras (kontrollera versionen före och efter). `dpkg --audit` är tom. Status `installed`/`verified`. |
| `patch-bulk` | Uppdatera alla med ett undantag. | Undantaget uppdateras inte. Inga paket tas bort. |
| `kernel-update` | Installera en kärnuppdatering. | Den installeras i executor-uniten utan sandlådefel. `Restart required` visas. |
| `reboot` | Kör ett omstartsjobb (Full). | Exakt en omstart sker, och jobbet verifieras först efter ny boot och komplett inventering. |
| `long-running-install` | Använd ett labbpaket vars postinst tar mer än 90 minuter, eller bromsa en spegel. | Inget avbryts. Jobbet förblir running och slutförs med verkligt resultat. Inga parallella jobb startar. |
| `interrupted-job` | Stoppa agenttjänsten under en pågående installation (`systemctl stop`). | Pakethanteraren fortsätter. Efter återstart blir det `OUTCOME_UNKNOWN` med en lokal spärr och ingen omkörning. |
| `agent-crash` | Kör `kill -9` mot agentprocessen under ett jobb. | Samma beteende som `interrupted-job`. Journalen är bevarad. |
| `power-loss` | Gör en hård avstängning av VM:en under en installation. | Efter start blir det `OUTCOME_UNKNOWN` med en spärr. `dpkg --audit` och motsvarande visar läget. Ingen automatisk reparation sker. Spärren hävs bara med `release-hold`. |
| `claim-abandoned` | Bryt nätet direkt efter erbjudandet, innan executorn startar. | `CLAIM_ABANDONED` (action) och ingen installation. |
| `outcome-unknown` | Låt executorn vara igång när agenten utvärderar. | Utfallet observeras men slutförs inte. Sent resultat sparas som `lateReport` utan att spärren släpps. |
| `offline-repair` | Koppla bort nätet och kör `patchplan-home-maint repair`. | Det lyckas utan server och utan nedladdning. |
| `offline-uninstall` | Avinstallera offline, först under en pågående mutation och sedan när värden är ledig. | Avinstallationen vägrar under mutation och tar bort agenten när värden är ledig. Evidens, Guard och trust store bevaras. |
| `signed-upgrade` | Kör `patchplan-home-maint upgrade --download` mot en högre labbversion. Den ska vara signerad med en labbreleasenyckel som bara är betrodd på labbvärdarna, aldrig produktionsnyckeln och aldrig acceptansnyckeln. | Uppgraderingen sker transaktionellt. Policy, token, replay och journal bevaras. |
| `rollback` | Kör `patchplan-home-maint rollback`, försök sedan igen och försök även till en release före 3.3.0. | Ett steg tillbaka fungerar, ett andra försök nekas och rollback till en release före 3.3.0 nekas. |
| `revoked-token` | Återkalla token i GUI:t. | Agenten får 401/403. Resultat behålls och inventering upphör. Lokala verktyg fungerar fortfarande. |
| `tampered-package` | Ändra en byte i en paket-ZIP, eller servera ett paket som signerats med en annan nyckel men har rätt hashar. | Paketet nekas före körning, och installationen är oförändrad. |
| `compromised-server` | Servera ett eget launcher-kommando, egna jobb med otillåtna argument och en egen releasenyckel från en manipulerad server. | Inget körs utan lokal verifiering. Guard och allowlist nekar, och lokal policy är oförändrad. |
| `full-disk` | Fyll `/var` och därefter `/etc` under jobb och under uppgradering. | Guard går till stängt läge. Uppgraderingen lämnar installationen oförändrad eller återställbar via `repair`. Ingen tyst frigivning sker. |
| `migration-323` | Installera 3.2.3 (agent 3.1.x), uppgradera servern till 3.3.0 och migrera värden via launcherns Migrate. | Värden visar *Inventory only* före migreringen och får inga jobb. Efter migreringen visas 3.2.0, spärrar och journaler bevaras och planerade jobb återupptas. |

## 4. Testfall per Windows-plattform

Testfallen gäller Windows 11, Windows Server 2022 och Windows Server 2025. Varje test körs både med kanalen Windows Update och, där WinGet stöds (Windows 11 och Server 2025), med kanalen WinGet.

| Test-ID | Utförande | Förväntat resultat |
|---|---|---|
| `install-clean` | Kör launchern i förhöjd 64-bitars PowerShell och etablera nyckel-ID. | Verifiering sker före körning. Uppgiften skapas med `ExecutionTimeLimit` PT0S och `MultipleInstances` IgnoreNew (`(Get-ScheduledTask …).Settings`). |
| `inventory`, `local-policy`, `reboot`, `claim-abandoned`, `outcome-unknown`, `offline-repair`, `offline-uninstall`, `signed-upgrade`, `rollback`, `revoked-token`, `tampered-package`, `compromised-server`, `full-disk`, `migration-323` | Samma som för Linux men med `Maint-Windows.ps1` och Windows Update-API:et. Vid `migration-323`: kontrollera också att uppgiften från 3.2.3, som hade 12 timmar, efter uppgraderingen har PT0S och oförändrat aktiverat läge. | Som för Linux. |
| `windows-update-install` | Installera en KB i Windows Update-kanalen. | Exakt den KB:n installeras, och verifieringen kräver evidens efter boot. |
| `winget-upgrade` | Uppgradera ett valt paket och därefter alla utom ett undantag (Windows 11 och Server 2025). | Endast tillåtna ID:n uppgraderas. Undantag respekteras. |
| `long-running-install` | Använd ett MSI eller en KB som tar mer än 12 timmar, eller en simulerad installation som håller `Global\_MSIExecute` längre än 12 timmar. | Uppgiften avbryts inte och ingen andra instans startar. Resultatet rapporteras en gång. |
| `concurrent-task-start` | Kör `Start-ScheduledTask` upprepade gånger under en pågående körning. | Inga parallella körningar sker (IgnoreNew, runner.lock och executor.lock). |
| `upgrade-during-mutation` | Starta `Maint-Windows -Operation Upgrade` under en installation. | Det vägras. Installationen fortsätter. |
| `uninstall-during-mutation` | Starta `Maint-Windows -Operation Uninstall` under en installation. | Det vägras. Inget dödas. |
| `interrupted-job`, `agent-crash`, `power-loss` | Kör `Stop-Process` mot motorn (inte mot installationen), använd `taskkill` och gör en hård avstängning. | Resultatet blir `OUTCOME_UNKNOWN` med en spärr. Journalen bevaras och inget körs om. |
| `powershell-5.1`, `powershell-7` | Kör `scripts/*.test.ps1` under båda skalen och dokumentera versionen med `$PSVersionTable`. | Alla PASS. |

## 5. Server och bygge (`server-image`)

| Test-ID | Kommando och utförande | Förväntat resultat |
|---|---|---|
| `docker-build` | Från en ren checkout av commiten: `docker buildx build --platform linux/amd64 --provenance=mode=max --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY="$RELEASE_PUBKEY" --metadata-file evidence/build/server-image.metadata.json -t <registry>/patchplan-home:3.3.0 --push .` med pinnade basbilder, inga andra build-argument och inga extra byggkontexter. Hämta indexet och manifestet med `docker buildx imagetools inspect --raw` till `evidence/image/` (`docs/RELEASE-ACCEPTANCE.md` 4.4). | Bygget lyckas. Alla teststeg körs, och testmarkörerna finns i `/usr/share/patchplan-home/tests/`. Provenance visar `Dockerfile`, commiten och de pinnade basbildsdigests. |
| `image-scan` | Skanna exakt den byggda manifestdigesten, inte en tagg: `trivy image --format json -o evidence/scan/server-image.trivy.json <registry>/patchplan-home@<manifestdigest>` med en aktuell databas, under testperioden. | Inga oåtgärdade CRITICAL-sårbarheter. Undantag motiveras skriftligt i `scan.exceptions`. Rapporten anger samma image-ID och manifestdigest som evidensen. |
| `reproducible-build` | Gör två rena byggen på olika värdar med samma commit och samma basbildsdigests. Jämför paketen med `sha256sum`, och kör även `python3 -I scripts/reproducible-build.test.py`. | Byte-identiska paket. |
| `ci-linux`, `ci-windows` | Kör GitHub Actions-workflowen `ci` för commiten (alla jobb inklusive `migration-323` och `release-readiness`). Verifiera attestationen med `gh attestation verify ci-results.json --repo <ägare/repo>` och lägg paketet i `evidence/attestations/`. | Alla jobb är gröna. `ci-results.json` har commiten och migreringen PASS. |
| `synology-proxy` | Konfigurera DSM-proxyn enligt README (TLS hela vägen eller isolerat segment). Logga in, registrera en agent och kör ett jobb via proxyn. | Allt fungerar. Agenten nekar ett ogiltigt certifikat. |
| `direct-backend-denied` | Från en annan LAN-värd: `curl http://<vm>:8089/healthz` och `curl -H 'X-Forwarded-Proto: https' http://<vm>:8089/`. Kontrollera DOCKER-USER-regeln. | Anslutningen blockeras eller får 403. Inga token eller lösenord syns i klartext i en paketfångst i standardläget. |
| `backup-restore-during-job` | Ta en ögonblicksbild under ett pågående jobb och återställ med `--tokens=revoke` respektive `keep` (README). Kör också volymrollbacken enligt `MIGRATION-ROLLBACK.md` 6.2. | Pågående jobb blir unknown. Återkallade token aktiveras inte igen. Den gamla volymen förblir orörd tills återställningen har verifierats. |
| `browser` | Testa Firefox, Chrome och Edge mot GUI:t (inloggning, jobb, rapporter, PDF och SMTP-test) och granska CSP-överträdelser i konsolen. | Inga CSP-fel och inga JS-fel. Rapporter och e-post fungerar. |

## 6. Tvärgående testmoment

| Moment | Var | Hur |
|---|---|---|
| Verkliga paketinstallationer | Linux- och Windows-VM | `patch-selected`, `patch-bulk`, `kernel-update`, `windows-update-install` och `winget-upgrade` mot riktiga distributionsspeglar |
| Kärnuppdatering och reboot | Linux-VM | `kernel-update` och `reboot` (kontrollera `uname -r` före och efter) |
| Strömavbrott och processkrascher | VM | `power-loss` (hård avstängning från hypervisorn), `agent-crash` och `interrupted-job` |
| Full disk | VM | `full-disk` med en loop-enhet eller ett separat litet filsystem för `/var`/`/etc` respektive `C:\ProgramData` |
| Migrering från 3.2.3 | VM, en per plattform | `migration-323` med den pinnade baselinen |
| Uppgradering och rollback | VM | `signed-upgrade` och `rollback`, även med en krasch mitt i uppgraderingen (`repair` / `RecoverUpgrade`) |
| Manipulerade paket och komprometterad server | VM i isolerat nät | `tampered-package` och `compromised-server`. Servern ska vara en kontrollerad labbinstans. |
| Produktionssignering | Releasebyggaren | Bara ägarens releasenyckel. Inga tillfälliga nycklar. Därefter kontrollerar signeringskontrollen hela uppsättningen. |

## 7. Slutlig release-gate

1. Lägg alla signerade dokument (`<plattform>.json` och `.sig`), `logs/`, `attestations/`, `build/`, `image/` och `scan/` i `evidence/`. Varje `server-image`-test spelas in med `--image-metadata` (eller `--image <digest>`), så att loggen namnger imagen.
2. Pinna basbilderna i Dockerfile:n (`docs/RELEASE-ACCEPTANCE.md` avsnitt 3), committa och upprepa testerna om commiten ändras. Evidensen är bunden till commiten, till den committade Dockerfile:ns SHA-256 och för `server-image` till byggkonfiguration, image och skanning (avsnitt 4.4). Evidens i schema v1 måste spelas in på nytt.
3. Kör från en ren checkout av `RELEASE_COMMIT`:

```bash
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --dockerfile Dockerfile \
  --evidence evidence --evidence-pubkey "$ACCEPTANCE_PUBKEY" --git-commit "$RELEASE_COMMIT"
```

Förväntat resultat: `RELEASE GATE: PASS for release 3.2.0` med raden `approved server image: <repo>@sha256:…` först när varje punkt i `release/acceptance-requirements.json` har signerad PASS-evidens. Varje FAIL-rad som gaten skriver ut är en kvarstående blockerare. Ingen release får godkännas genom att sänka kraven, ta bort testfall eller skapa evidens för tester som inte har körts.
