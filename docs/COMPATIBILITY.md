# Patchplan Home 3.3.0 – kompatibilitet (H-09)

Gäller endast Patchplan Home Edition.

## Versioner i den här releasen

| Komponent | Version | Var den anges |
|---|---|---|
| Server (container) | 3.3.0 | `package.json` `version` |
| Agentpaket (release) | 3.2.0 | `package.json` `agentVersion`, `release.json` |
| Linux-agent (Go) | 3.2.0 | `components.linux` och binären (`--version`) |
| Windows-agent (Runner.ps1 + Go-motor) | 3.2.0 | `components.windows` |
| Lokal Guard | 3.2.0 | `components.guard`, `patchplan-guard version`. `build.py` kontrollerar att `guard/main.go` stämmer |
| Agent-API | 1 | `components.api`, skickas av agenten som `agentApi` |
| Releaseschema | `patchplan-home-release-v2` | `release.json`, verifieras av launcher, `setup.sh`/`Setup.ps1`, maint och Guard |
| Trust store-schema | `patchplan-home-trust-v1` | `/etc/patchplan-home-release-trust/release-keys.json` och `C:\Program Files\Patchplan Home Release Trust\release-keys.json` |
| Jobbjournal | schema 2 (`mutationStarted`, `executorLaunched`) | Agenternas tillståndskataloger. Schema 1 läses och migreras. |
| Releaseinnehåll | `patchplan-home-release-contents-v1` | `packaging/release-contents.json`. Installerade verifierare kräver minimimängden, så att senare releaser kan lägga till filer; gaten kräver exakt mängd. |
| Acceptansevidens | `patchplan-home-acceptance-evidence-v2` (krav `patchplan-home-acceptance-requirements-v2`); v1 nekas uttryckligen och måste spelas in på nytt (K-13) | `release/acceptance-requirements.json`, `docs/RELEASE-ACCEPTANCE.md` |
| Windows-uppgift | utan exekveringsgräns (PT0S), IgnoreNew | Uppgifter från före 3.3.0 normaliseras vid uppgradering och repair. |

## Server 3.3.0 mot agenter

| Agentversion | Status | Beteende |
|---|---|---|
| 3.2.0 (den här releasen) | **Stöds, lägsta version för underhållsjobb** | Alla 3.3.0-skydd gäller: lokala spärrar, journal schema 2, ingen kill under paketoperationer, leveransklasser, lokal releaseverifiering, offline-underhåll. |
| 2.2.0–3.1.x (bland annat 3.1.9/3.1.10 från 3.2.3) | **Endast inventering tills värden uppgraderats** | Servern tar emot poll, inventering och rapporter (API 1). Den erbjuder dock inga underhållsjobb (patch eller omstart), och ett claim nekas med 403. Agent status visar *Update required* och *Inventory only*. Skälet är att äldre agenter saknar 3.3.0-skydden (H-10, H-04, H-07, N-03, N-13 och N-14) och inte får kringgå dem. Jobb som redan pågick vid serveruppgraderingen kan fortfarande rapporteras. Uppgradera med den verifierande launchern, så återupptas planerade jobb med samma registrering. Lägsta version för underhållsjobb är `minimumMutatingAgent` i `schedule.mjs`. |
| 2.0.158–2.1.x | Endast migrering | Servern svarar 403 på claim, Trivy-data och borttagning. Agenten måste uppgraderas lokalt. |
| Äldre än 2.0.158, eller okänd version | Blockeras | 426 `Agent 2.0.158 or later required`. |
| Annan `agentApi` än 1 | Blockeras | 426 `Unsupported agent API`. |

Servern kan aldrig uppgradera en agent på distans. `agent-update`, `agent-check`, `go-stage` och nedladdning av runner returnerar 410. Uppgradering sker bara lokalt: med launchern på värden (3.2.3-värdar) eller med `patchplan-home-maint upgrade` / `Maint-Windows.ps1 -Operation Upgrade` (värdar med 3.3.0-verktygen).

## Agent mot lokal Guard

| Kombination | Status | Kommentar |
|---|---|---|
| Agent 3.2.0 + Guard 3.2.0 | **Stöds** | Installeras och uppgraderas alltid tillsammans ur samma signerade release. |
| Agent 3.2.0 + Guard 3.1.x | Stöds inte | Kan bara uppstå om en uppgradering avbröts. Agenten rapporterar `GUARD_VERSION_UNKNOWN`, och `patchplan-home-maint repair` (eller `Maint-Windows -Operation Repair`) återställer en konsistent release. Guard 3.1.x saknar `release-verify`, `rotation-verify` och den beständiga replay-gränsen. |
| Agent 3.1.x + Guard 3.2.0 | Stöds inte | Uppstår inte vid normal installation. |

Det lokala underhållsverktyget skickar aldrig okända flaggor till runtimes äldre än 3.2.0. `--maintenance-check` används bara mot agenter som rapporterar 3.2.0 eller senare, och äldre värdar hanteras av launcherns legacy-väg.

## Server 3.2.3 mot agenter 3.2.0

Stöds inte och är inte testat. Uppgradera servern först och värdarna därefter. Mellan de två stegen får värdarna bara inventering, inga underhållsjobb. Om servern rullas tillbaka till 3.2.3 behåller 3.2.0-agenterna sina lokala spärrar. Den gamla servern förstår dock inte `localHold`, `deliveryDiagnostic` eller `lateReport`, och dess paket är osignerade, så de verifierande verktygen vägrar installera dem.

## Databas och konfiguration

- Schemaändringar i 3.3.0 är bara tillägg: kolumnerna `schedule_result.late_report` och `schedule_runner.local_hold`. De skapas automatiskt vid start. Befintliga data, profiler och scheman bevaras.
- En 3.2.3-server ignorerar de nya kolumnerna. En säker rollback av servern återställer ändå den säkerhetskopia som togs före uppgraderingen (se MIGRATION-ROLLBACK).
- Ny obligatorisk serverkonfiguration: `PATCHPLAN_BACKEND_TRANSPORT` (`tls`, `loopback-proxy` eller `isolated-http`; i compose är standard `loopback-proxy`) och, för `isolated-http`, `PATCHPLAN_TRUSTED_PROXIES`. Om varken ett giltigt val eller ett TLS-certifikat finns startar servern inte. Det finns ingen tyst klartextfallback.
- Restore kräver numera ett uttryckligt `--tokens=revoke|keep`. `keep` behåller bara token som fortfarande är giltiga i den nuvarande databasen och nekas om den saknas.

## Plattformar

Agentpaketen byggs för `linux-amd64`, `linux-arm64` och `windows-amd64`. Pakethanterarna apt, dnf/dnf5, zypper och apk stöds (se SECURITY-MODEL.md). Native-verifiering på respektive distribution och på Windows har inte gjorts i 3.3.0-arbetsmiljön (se TEST-MATRIX).
