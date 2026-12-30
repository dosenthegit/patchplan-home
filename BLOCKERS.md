# Det här återstår och kräver dig

Alla fall är **P0 för produktionsrelease**. De hindrar inte granskning, pull request eller `ci`. Använd bara engångsmaskiner i ett isolerat nät, aldrig docker eller monitor. Avsluta aldrig en pakethanterare och ta aldrig bort lås eller journaler.

Ett resultat räknas bara för commit `b55b5e7`. Skicka JSON-filerna, resultatsidan för varje jobb och agentloggen.

## Förbered en gång

**Server** på en labbmaskin med Docker, i en klon av grenen:

```bash
git rev-parse HEAD      # b55b5e7197b2131233bb5ec4b449226b68d0128e
bash scripts/build-lab-image.sh ci
```

Det ger imagen `patchplan-home:ci-signed` med installerbara labbpaket. Starta den med ett eget Composeprojekt och en tom volym. Sidan *Agent management* visar installationskommandona.

**Windows** (Windows 11 och helst Server 2022 eller 2025) med minst två väntande uppdateringar och två WinGet-program som är maskininstallerade och har en ny version. Ta en ögonblicksbild. Kör som administratör:

```powershell
Set-Content C:\ProgramData\patchplan-lab.txt pph-lab-1
New-Item -ItemType Directory C:\lab -Force
# kopiera lab\windows\native-check.ps1 till C:\lab
```

**Linux:** engångsmaskiner med Fedora, Rocky eller RHEL, openSUSE Leap och Alpine enligt `source/lab/README.md`.

## 1. Börja här: vad Windows verkligen svarar (X-01, X-02, X-03)

Läser bara. Tar några minuter och avgör om antagandena håller.

```powershell
powershell.exe -ExecutionPolicy Bypass -File C:\lab\native-check.ps1 -Operation Probe -NoWinGet -AsSystem -OutFile C:\lab\probe-51.json
pwsh.exe -ExecutionPolicy Bypass -File C:\lab\native-check.ps1 -Operation Probe -AsSystem -OutFile C:\lab\probe-7.json
```

| Förväntat | |
|---|---|
| `isSystem` | `true` |
| `offered`, `installed` | `updateId` är ett GUID, `revision` är ett heltal över 0 på varje rad |
| `updateAgentBusy` | `value` är `true` eller `false`, inte tomt |
| `winget.updateParameterSets` | Minst en rad med både `object` och `version` sanna |
| `winget.offered` | `source` är ifylld, `entries` är 1, `comparedWithItself` är `Equal` |

Avviker något: skicka filerna och gå inte vidare. Agenten nekar då säkert, men kan inte användas för det fallet.

## 2. Windowsfall

| ID | Gör så här | Förväntat |
|---|---|---|
| **W-01**, X-01 | Starta `native-check.ps1 -Operation OtherUpdate -Kb <KB-A> -AsSystem -OutFile C:\lab\other.json`. Beställ `<KB-B>` i *Patches* medan den installerar | Jobbet väntar och installeras sedan en gång. KB-A avbryts inte |
| **W-02** | Kör `msiexec /i <valfri godartad msi> /qn`. Beställ under tiden ett WinGet-program i *Patches*, och sedan *Install all* för WinGet | Det namngivna jobbet: *Action required*, `PACKAGE_MANAGER_BUSY`, inget återförsök. *Install all* väntar och installerar sedan |
| **W-03**, X-07 | Beställ en KB, ett WinGet-program och ett Linuxjobb samma minut. Upprepa sedan med ett lokalt lås från W-04 eller X-06 | Aldrig två ändringar samtidigt på Windows. Linux fortsätter. Med lås startar ingen kanal, men inventering fungerar |
| **W-04**, X-05 | Beställ en version av ett program med EXE-installerare och ett med MSIX | *Installed* bara när exakt den versionen syns. Annars *unknown* och lås. Inget annat program startar |
| **X-01, K03** | Öppna en KB i *Patches*. Låt hosten få en ny revision under samma KB (Defender-definitioner får det flera gånger om dagen), begär inventering och beställ sedan från den gamla sidan | *The offer has changed since this page was loaded*. Ingen beställning finns i *Schedules* |
| **X-01, X-03, K02** | Skapa ett schema *med* namn på en KB, och ett med ett WinGet-ID | Installeras i första försöket. Erbjudandet i agentens journal innehåller versionen. Saknar modulen `-Version` nekas WinGet-jobbet: `CANDIDATE_UNCLEAR` |
| **K04, K07** | Gör en utrullning med Windowshosten som pilot och en Windowshost till. Först en namngiven KB, sedan *Install all* med ett undantag | Den andra hosten väntar tills pilotens nya inventering visar samma UpdateID och revision. Undantaget får finnas kvar. Avinstallera ett WinGet-program efter jobbet och sök igen: utrullningen släpps inte |
| **N01, N12** | Beställ en KB i *Patches* med *Latest allowed version*. Låt en ny revision komma innan jobbet startar, till exempel med Defender-definitioner | Den nya revisionen installeras. Byts KB:n mot ett annat UpdateID blir det `SOURCE_CHANGED` |
| **N01, N13** | Samma sak för tre WinGet-program: MSI, EXE och MSIX. Kör `winget pin add --id <ID> --blocking` på ett fjärde och beställ det | De tre får senaste versionen, maskininstallerat och från samma katalog. Skriv ner vad som händer med det låsta. **Uppdateras det ändå: stoppa och meddela** |
| **N03** | Beställ ett WinGet-program, och ta sedan bort katalogen `winget` ur `winget source list` i labbet | `SOURCE_CHANGED` eller `PACKAGE_STATUS_UNKNOWN`. Inget startar |
| **N06** | Skapa ett schema med ett aktuellt och ett gammalt program, sedan ett med ett som inte är installerat | Första: bara det gamla uppdateras, båda redovisas. Andra: `PACKAGE_NOT_INSTALLED`, inget startar |
| **N14, N15, K15** | Gör en utrullning med Windowshosten som pilot för *Install all*. Beställ ett jobb till på piloten i den andra kanalen | Den andra hosten väntar tills båda är klara och en ny inventering visar allt som ändrades |
| **X-02** | Installera en KB, starta om, begär inventering | Ett tidigare okänt jobb för samma KB stängs bara om revisionen stämmer. Låset ligger kvar tills du släpper det |
| **X-06** | Labbfallen `interrupted-job` och `agent-crash`, se nedan | *Unknown* med lås, eller ett sant resultat. Aldrig en andra installation |
| **X-08** | Beställ en stor uppdatering som inte är hämtad, med kort startfönster | Stängs fönstret under hämtningen installeras inget: `START_WINDOW_EXPIRED` |
| **W-09** | `powershell -File scripts\windows-task-native.test.ps1`, samt labbfallet `concurrent-task-start` | IgnoreNew, PT0S, SYSTEM. Ingen andra instans |
| **W-10** | Labbfallen `powershell-5.1` och `powershell-7`. `ci` kör samma svit på Server 2025 | Alla skript PASS |
| **W-11** | Labbfallen `upgrade-during-mutation`, `offline-uninstall`, `signed-upgrade`, `rollback` | Nekas under installation. Fungerar efteråt. Guard och journal är kvar |

Efter varje fall, från både `powershell.exe` och `pwsh.exe` om båda kanalerna används:

```powershell
pwsh.exe -ExecutionPolicy Bypass -File C:\lab\native-check.ps1 -Operation Evidence -AsSystem -OutFile C:\lab\<fall>.json
```

Token maskeras. Läs ändå igenom filen innan du skickar den. Släpp ett lås så här, när du har kontrollerat hosten:

```powershell
& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation ReleaseHold -Channel windows-update -HoldCode OUTCOME_UNKNOWN
```

## 3. Linuxfall (K01, L-02, L-03, L-04, X-09, N01, N02, N08–N11)

```bash
python3 lab/switchboard.py serve --lab /lab/lab.json &
python3 -I lab/lab.py check --lab /lab/lab.json
for p in fedora rocky opensuse-leap alpine; do
  python3 -I lab/lab.py try --lab /lab/lab.json --platform $p --tests inventory,latest-version,exact-version,busy-queue,interrupted-job,outcome-unknown
done
python3 -I lab/lab.py try --lab /lab/lab.json --platform alpine --tests offline-repair
```

| | `latest-version` | `exact-version` | `busy-queue` |
|---|---|---|---|
| **Fedora, Rocky** | 3.0 installeras fast 2.0 visades. Inget annat ändras | 2.0 installeras fast 3.0 publiceras. Dras 2.0 tillbaka installeras inget | Namngivet paket avslutas utan ändring. Två *Install all* väntar: *installed*, sedan *noop* |
| **openSUSE** | Samma | Samma | Fem namngivna jobb väntar och installeras i ordning |
| **Alpine** | Samma, och `/etc/apk/world` är oförändrad | *Patches* erbjuder bara senaste. Ett exakt schema slutar i `CANDIDATE_UNCLEAR` | Namngivet paket avslutas utan ändring. Två *Install all* väntar |

Prova även ett vanligt, signerat paket från distributionen: beställ `tzdata` i *Patches*, en gång per val. Med *Exact version* ska den visade versionen installeras. På openSUSE ska leverantören vara oförändrad (`rpm -q --qf '%{VENDOR}' timezone`).

Fallen är bara körda med apt. Fel kan därför ligga i testet: skicka loggen från `<state>/development/`.

## 4. E-01

Två Linuxhostar och en Windowshost med båda kanalerna, mot samma server. Gör 5–10 beställningar inom två minuter, flera på samma host. Använd både *Patches* och ett dagligt schema med paketnamn. Låt en Linuxhost vara upptagen av egen `apt-get install`. Starta om servern medan jobb väntar, avbryt ett väntande jobb och låt en version hinna bytas för ett jobb med senaste och ett med exakt.

**Förväntat:** en ändring i taget per host, i beställningsordning. Hostarna arbetar samtidigt. Minst ett jobb går från väntan till *installed*. Senaste tar den nya versionen, exakt nekas. Det avbrutna startar aldrig. Spara resultatsidan för varje jobb med försökens tider.

## 5. E-02

Följ `GITHUB-IMPORT.md`. Skicka länken till `ci`-körningen, försöksnummer och commit.
