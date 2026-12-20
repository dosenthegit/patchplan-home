# Patchplan Home 3.3.0 – säkerhetsmodell

Gäller endast Patchplan Home Edition. Dokumentet beskriver vad Home skyddar mot, vad lokala Guard faktiskt garanterar (N-07) och vilka kommandon agenterna kör per pakethanterare (H-12).

## Hotmodell och skyddsgräns

| Komponent | Antagande | Följd |
|---|---|---|
| Servern (container, databas, admin-session) | Kan vara komprometterad | Servern kan bara *erbjuda* jobb inom det som värdens lokala policy redan tillåter. Den kan inte höja policyn, byta betrodd releasenyckel, köra godtycklig kod eller avinstallera agenten på distans. |
| Agenttoken för en värd | Kan vara komprometterad | En token kan förfalska rapporter för sin egen värd och kanal, men den kan inte påverka andra värdar. Rapporter som kommer in efter att ett jobb är stängt sparas bara som evidens (`lateReport`) och släpper aldrig en spärr. |
| Lokal root / SYSTEM | Utanför skyddsgränsen | Den som har lokal root kan ändra eller ta bort Guard, policy och trust store. Home skyddar inte mot den lokala administratören. |
| Releasebyggarens privata nyckel | Finns bara hos releasebyggaren | Nyckeln får aldrig ligga i repot, serverimagen eller agentpaketet. Servern distribuerar releaser men etablerar inget förtroende. |

## Lokal Guard: vad den garanterar (N-07)

Guard (`patchplan-guard`) är ett lokalt installerat program. Det har ingen nätverksåtkomst, kör inga kommandon och använder inga sökvägar eller nycklar som servern väljer. Agenten frågar Guard före varje jobb, och ett jobb körs bara om Guard svarar `admitted` (0).

Guard prövar följande, i den här ordningen:

1. **Policyfilens integritet.** Policyfilen (`<kanal>.json`), manifestet och replay-katalogen måste ägas av och bara vara skrivbara för root/SYSTEM eller Administrators, utan reparse points eller symlänkar i sökvägen. Manifestets SHA-256 måste stämma med policyns `manifestSHA256`, och de installerade filerna måste stämma med manifestet. Om något av detta inte stämmer svarar Guard med kod 10 eller 11.
2. **Giltighetstid.** Jobbets deadline ska ligga i framtiden och högst 24 timmar framåt.
3. **Lokalt UTC-fönster.** Fönstret `startUTC`–`endUTC` anges i minuter (0–1440) och sätts bara lokalt. Servern kan inte flytta det.
4. **Behörigheter.** `allowPatch`, `allowPatchAll` och `allowReboot` sätts bara lokalt, när Guard konfigureras första gången. En uppdatering (`Configure-Guard -Refresh` på Windows, `configure-guard-linux.py --refresh`, som maint-verktyget anropar vid uppgradering på Linux) behåller den befintliga policyns flaggor, fönster och godkännandenyckel. Den avbryts om agentens lokala inställningar har lägre behörighet än policyn. Att höja en behörighet kräver en ny lokal konfiguration av administratören.
5. **Jobbets form.** Jobbets action måste vara kanalen eller `reboot`. Ett jobb får ange högst 50 paket och 2 500 undantag, och varje paketnamn måste följa den gemensamma grammatiken (`shared_strict.go`, samma regler i agenterna och i Runner.ps1).
6. **Restricted-profilen.** Varje jobb måste ha en Ed25519-signatur gjord med en godkännandenyckel som administratören har lagt in lokalt. Signaturen täcker enhet, kanal, jobb-id, action, deadline, paket och undantag.
7. **Replay- och frekvensskydd.** Varje jobb-id kan användas en gång, och deadline måste ligga efter en beständig, monoton gräns. Guard godkänner högst ett jobb per UTC-minut och högst en omstart per UTC-dygn. Om Guard kraschar efter att en markör skapats förbrukas tillståndet, alltså stängt läge.
8. **Releaseverifiering.** `release-verify`, `rotation-verify` och `trust-show` arbetar mot den lokala trust store och följer samma regler som launcher och maint-verktyg.

### Vad Guard inte garanterar

- **Paketens innehåll.** Guard begränsar *vilka* operationer som får köras och *när*, men inte vad ett legitimt paket gör. Paket från konfigurerade repositories kör sina egna installationsskript med root/SYSTEM-behörighet (dpkg maintainer scripts, RPM-scriptlets, apk-triggers, MSI custom actions, WinGet-installers). Repositories och signeringsnycklar för paketen hanteras av operativsystemet, inte av Patchplan.
- **Urvalet inom tillåtna jobb.** När `allowPatchAll` är satt kan servern begära att alla erbjudna uppdateringar installeras inom fönstret.
- **Serverstyrda undantag.** Undantag (excluded) som servern skickar är en bekvämlighet. De är ingen lokal säkerhetsgräns: en komprometterad server kan utelämna dem. Behöver ett paket aldrig uppdateras ska det låsas lokalt (`apt-mark hold`, `dnf versionlock`, `zypper addlock`, `/etc/apk/world`, WSUS/GPO eller WinGet pin).
- **Lokal root.** Den som har lokal root/SYSTEM kan ändra Guard. Det ligger utanför modellen.
- **Inventering.** Den inventering och de rapporter som agenten skickar bygger på agenttoken och är ingen oberoende bevisning. Därför kräver en serverside-release av ett oklart jobb en uttrycklig administratörsattest om att värden kontrollerats lokalt.

## Kommandon per pakethanterare (H-12)

Agenterna kör bara de kommandon som listas här. Linux-agenten kontrollerar varje kommando mot en allowlist (`authorizedCommand` i `agents/go/main.go`) innan det startas, och Runner.ps1 gör samma sak för WinGet (`Invoke-WinGet`). Kommandona körs utan skal och med `LC_ALL=C`. Paketoperationer körs i en egen transient systemd-enhet (`systemd-run`), och Linux sätter `DEBIAN_FRONTEND=noninteractive`. När en transaktion väl har startat avbryts den inte av någon tidsgräns.

### Linux

| Hanterare | Uppdatera index | Uppgradera allt | Uppgradera valda paket | Undantag | Före jobb |
|---|---|---|---|---|---|
| apt (Debian, Ubuntu) | `apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=1 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 update` | `apt-get -y -o Dpkg::Options::=--force-confold --no-remove upgrade` | `apt-get -y -o Dpkg::Options::=--force-confold --no-remove --only-upgrade install -- <paket>` | Tillfällig preferences-fil med `Pin-Priority: -1` per paket, plus befintlig `/etc/apt/preferences` (`-o Dir::Etc::preferences=`) | `dpkg --audit` måste vara tom, annars stoppas jobbet (ingen automatisk dpkg-reparation) |
| dnf / dnf5 (RHEL, Rocky, Alma) | `dnf -q --setopt=timeout=15 --setopt=retries=1 --refresh makecache` | `dnf -y --refresh upgrade` | `dnf -y --refresh upgrade <paket>` | `--exclude=<paket>` per undantag, högst 2 500 | `rpm -qa --quiet` |
| zypper (openSUSE Leap) | `zypper --non-interactive refresh` | `zypper --non-interactive --no-refresh update` | `zypper --non-interactive --no-refresh update <paket>` | Isolerad kopia av `zypp.conf` och lockfil i `/tmp/patchplan-zypper-locks-*` via `ZYPP_CONF`. Systemets lås behålls. | `rpm -qa --quiet` |
| apk (Alpine) | `apk update` | `apk upgrade` | `apk upgrade -- <paket>` | `apk upgrade --no-self-upgrade --ignore -- <paket…>`. Vid valda paket ignoreras alla andra installerade paket. | `apk info -e apk-tools` |

Egenskaper som gäller för alla hanterare:

- `--no-remove` (apt) och `update`/`upgrade` i stället för `dist-upgrade` innebär att agenten aldrig tar bort paket för att lösa beroenden.
- `--force-confold` behåller lokalt ändrade konfigurationsfiler.
- Paketnamn valideras mot `^[A-Za-z0-9][A-Za-z0-9.+_-]{0,119}$`, med valfri Debian-arkitektur efter `:`. Ett namn kan därför aldrig börja med `-` och tolkas som flagga, inte heller för dnf och zypper, som saknar `--`.
- Om en paketprocess redan kör (apt, dpkg, unattended-upgrades, dnf, yum, rpm, zypper eller apk) startar agenten inget jobb. Den rapporterar `PACKAGE_MANAGER_BUSY` (action) och dödar aldrig en annan process.

### Windows

| Kanal | Mekanism | Argument |
|---|---|---|
| Windows Update | Windows Update Agent (COM: `Microsoft.Update.Session`) i SYSTEM-kontext. Inga kommandoradsargument. | Sökning efter ej installerade programuppdateringar. KB-undantag jämförs i versaler. Omstart bara via ett separat `reboot`-jobb när `allowReboot` är satt. |
| WinGet (användare) | `winget.exe` i användarens session | `upgrade --silent --disable-interactivity --id <id> --exact` per paket, eller `--all` när inga undantag finns. Med undantag expanderas `--all` till de installerade ID:n som inte är undantagna. Inventering sker med `export --output <fil> --include-versions --disable-interactivity`. |
| WinGet (system) | Kräver att administratören lokalt har godkänt avtalen (`acceptWinget`) | Samma argument som användarvarianten |

Den schemalagda uppgiften för en Windows-kanal har ingen exekveringsgräns (K-04). Inställningen är `ExecutionTimeLimit` PT0S och `MultipleInstances IgnoreNew`, så en andra instans startar aldrig medan en körning pågår. Uppgifter från äldre releaser, som hade 12 timmar, normaliseras vid installation, uppgradering, resume och repair. Det sker utan att uppgiftens aktiverade läge ändras och aldrig medan den körs. Ingenting i Home stoppar eller dödar en körande uppgift. Uppgradering, repair, rollback och avinstallation vägrar så länge `executor.lock` hålls eller MSI-aktivitet pågår. En deadline kan bara hindra att en mutation startar.

## Releaseförtroende

- Varje release har en kanonisk `release.json` och en Ed25519-signatur `release.sig`. Förtroendet etableras lokalt, aldrig av servern. Det sker antingen genom att launcherns SHA-256 kontrolleras mot releasebladet, eftersom launchern bär den publika nyckeln, eller genom `trust add-local`.
- Det finns ingen osignerad fallback. Ett osignerat utvecklingsbygge (`RELEASE-STATUS: UNSIGNED-DEVELOPMENT`) kan inte installeras.
- En nyckelrotation kräver en rotationspost som är signerad med den nuvarande betrodda nyckeln, och den verifieras lokalt av Guard (`rotation-verify`).
