# Patchplan Home 3.4.1

*Inte publicerad.* Fullständig engelsk text: `source/CHANGELOG.md` och `source/docs/MAINTENANCE.md#from-340-to-341`.

| Del | Version |
|---|---|
| Server, paket, Linuxagent, Windowsagent | 3.4.1 |
| Guard | 3.3.0, samma program |
| Agentprotokoll | 1, med frivilliga tillägg |
| Databasschema | 3 |

## Nytt

- **Tre tydliga val:** *Latest allowed version* (standard för valda paket), *Exact version* och *All available updates*.
- **Latest allowed version** tar den nyaste version som hosten själv tillåter när jobbet startar, från samma källa. Den kan vara nyare än den sidan visade.
- **Alpine Linux:** valda paket fungerar som *Latest allowed version*. Exakt version går inte där.
- **Dina gamla scheman är fortfarande exakta.** Redigera dem om de ska ta senaste versionen.
- Resultatet visar vad som hände med varje valt paket. Paket som redan är aktuella hoppas över och redovisas.
- **Rättat fel:** Debian- och Ubuntuhostar med unattended-upgrades räknades alltid som upptagna. Rättelsen finns i agenten, så hosten måste uppgraderas.
- Ett jobb som möter en upptagen pakethanterare väntar och försöker igen: högst sex försök på 30 minuter, aldrig efter startfönstret.
- **Rättat fel:** openSUSE-hostar visade aldrig några uppdateringar. Även här måste hosten uppgraderas.
- En kö per host, över alla kanaler. Minst 65 sekunder mellan två jobb i samma kanal.
- *Exact version* gäller exakt det som sidan visade. Har erbjudandet ändrats får du ladda om och beställa igen.
- På Debian, Ubuntu, Fedora, RHEL och openSUSE får pakethanteraren den exakta versionen. Finns den inte kvar installeras inget.
- Ett exakt schema gäller de versioner som hosten erbjuder när körningen når den. De byts inte under körningen. Nästa körning tar det som erbjuds då.
- **Piloter godkänns på bevis:** pilotens nya inventering ska visa allt som jobbet ändrade, och inget annat får pågå på piloten. Annars pausas utrullningen, med orsak.
- Högst 100 väntande jobb per host, även för återkommande scheman. Ett jobb som körs behåller sin plats.
- En start utan hostar syns som *Skipped*. Utdata från pakethanteraren visas även vid fel, maskerad.
- Starttid och lokala rättigheter kontrolleras en gång till direkt före installationen.
- En Windowsuppdatering känns igen på UpdateID och revision, ett WinGet-program på källa och version.
- En Windowsinstallation utan slutligt svar blir okänd och låser hosten, för båda kanalerna. Det gäller även WinGet *Ok* utan förväntad version.
- Sidan visar varför ett jobb väntar, dess plats, försöken och nästa möjliga tid.

## Statusar

| Status | Betyder |
|---|---|
| Queued | Ett annat jobb på hosten är före, eller en gräns för körningen gäller |
| Waiting for agent / package manager / inventory / maintenance window | Det som väntas på |
| Action required, `PACKAGE_MANAGER_BUSY_TIMEOUT` | Försöken är slut. Kontrollera hosten och beställ igen |
| Action required, `RETRY_NOT_POSSIBLE` | Pakethanteraren var upptagen, och sedan hindrade något annat omförsöket. Orsaken står i resultatet |
| Action required, `QUEUE_LIMIT` | Hosten hade redan 100 väntande jobb |
| Pilot rollout paused | En pilot kunde inte godkännas. Övriga hostar är orörda |
| Skipped · no eligible hosts | Schemat förföll, men ingen host fanns kvar |
| Action required, `PACKAGE_STATE_UNREADABLE` | Agenten kunde inte avgöra om något pågår |
| Action required, `CANDIDATE_CHANGED` | Hosten erbjuder inte längre den beställda versionen |
| Action required, `CANDIDATE_UNCLEAR` | Hosten kan inte säkerställa att exakt rätt version installeras. Alltid så för exakt version på Alpine |
| Action required, `SOURCE_CHANGED` | Uppdateringen kommer nu från en annan källa, arkitektur eller ett annat UpdateID. Kontrollera varför och beställ igen |
| Action required, `PACKAGE_NOT_INSTALLED`, `PACKAGE_HELD`, `PACKAGE_STATUS_UNKNOWN` | Ett valt paket är inte installerat, är låst eller går inte att bedöma. Inget startades |
| Action required, `PARTIAL_RESULT` | Några paket uppdaterades, andra inte. Listan visar vilka |
| Action required, `PLAN_NOT_ALLOWED` | Alpine: uppdateringen skulle även ta bort eller nedgradera något |
| Action required, `SOURCE_NOT_CONFIRMED` | DNF: rätt version, men källan kunde inte bekräftas |
| Action required, `INTENT_UNSUPPORTED` | Agenten är för gammal för senaste tillåtna version |
| Action required, *No update is offered for …* | Hosten erbjöd inte alla paket i schemat. Inget installerades |
| Action required, `VERSION_NOT_CONFIRMED` | Linux: installationen är klar men den beställda versionen finns inte på hosten |
| Action required, `HOST_HELD` | Den andra Windowskanalen har ett utfall som ingen har kontrollerat |

## Automatiska återförsök

| | Namngivna paket | *Install all* |
|---|---|---|
| APT, Zypper, Windows Update | Ja | Ja |
| DNF, WinGet, APK | Nej | Ja |
| Restricted-profil, agent 3.3.0 | Nej | Nej |

## Blandade versioner

| | Resultat |
|---|---|
| Server 3.4.1, agent 3.4.1 | Allt |
| Server 3.4.1, agent 3.3.0 | Fungerar som förut. Upptaget avslutar jobbet, och hosten installerar det som erbjuds i stunden. Senaste tillåtna version går inte att beställa. Sidan säger det |
| Server 3.4.0, agent 3.4.1 | Fungerar, utan återförsök |
| Restricted-profil | Fungerar, utan återförsök |

## Uppgradera

1. Beställ inga nya jobb. Låt pågående bli klara och ta en backup.
2. Uppgradera servern. Den skriver en kontrollerad kopia och migrerar sedan databasen.
3. Uppgradera en Linuxhost och en Windowshost lokalt och prova. Ta sedan resten.

**Stäng av återförsök:** `"busyRetries": 0` i serverpolicyn.

## Gå tillbaka till 3.4.0

1. Avbryt väntande jobb och låt pågående bli klara.
2. Ta bort `busyRetries` ur policyfilen. 3.4.0 startar inte med den.
3. Följ `source/docs/MAINTENANCE.md`, *Go back over a database schema*. **Lägg aldrig tillbaka kopian `before-schema` för hand:** gamla jobb och scheman skulle starta igen.
4. Alla väntande jobb är sedan avbrutna och alla scheman avstängda. Jämför med hostarna och slå på schemana ett i taget.

Radera aldrig agentens eller Guards filer på en host för detta. Agenter med 3.4.1 fungerar med server 3.4.0.
