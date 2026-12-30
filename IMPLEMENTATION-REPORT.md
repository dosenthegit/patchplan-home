# Genomförande

| Commit | |
|---|---|
| `5cc6745` | K11, K12, K14, K15: what a pilot proves, a host at rest, places in the queue; K13 on the server |
| `d056f25` | Three explicit intents: latest allowed version, exact version, everything (server and schema 3) |
| `3c6a59d` | Agents find and verify the latest allowed version; Alpine takes named packages again; lists of changes and outcomes |
| `819440a` | Tests of the latest allowed version in the agent |
| `1dc8bee` | The evidence arrives with the result; model, lab case and documents for the three intents |
| `85aba2d` | N07 and N25 in the regular tests |
| `7c23dcd` | Higher minimum counts for the new tests |
| `f24126e` | An upgraded agent scans again before a job relies on its inventory |
| `a7219be` | Two more cases: another catalog for a pilot, one architecture without proof |
| `ba922d9` | Terms are never widened step by step |
| `03a1bfa` | The PDF report is tested for the approved choice and the packages |
| `0db12aa` | Two agent tests reach the rule they are about |
| `b55b5e7` | The lab agent of the upgrade test names the source, as the real one does |

## Kontraktet

| `intent` | Vad användaren godkänner | `packages` | `versions` | `sources` |
|---|---|---|---|---|
| `latest` | Host, kanal, paket, arkitekturer och källa | Minst ett | Inga | En per paket |
| `exact` | Samma, och versionen | Minst ett | En per paket | Linux: en per paket |
| `all` | Alla uppdateringar, med egen bekräftelse | Tom | Inga | Inga |

- Fält som inte passar avsikten gör att hela jobbet nekas. Ett saknat fält eller en tom lista betyder därför aldrig *alla*.
- Agenten säger `jobIntentV1`, och servern svarar med samma flagga. En äldre agent får aldrig `latest`: `INTENT_UNSUPPORTED`.
- Avsikten ingår i begärans fingeravtryck. Samma begärans-ID med ändrat val nekas.
- *Redan aktuellt* kräver att pakethanteraren själv säger det. Att inget erbjuds räcker inte.

Fullständigt: `source/docs/AGENT-PROTOCOL.md`.

## Hur K01–K15 hanterats

| ID | Status | Hur |
|---|---|---|
| **K01** | Behållen för exakt | Pakethanteraren får den exakta versionen, som förut |
| **K02** | Behållen, utökad | Körningen binds en gång per host. Exakt binder versionen, senaste binder källan |
| **K03** | Behållen, utökad | Exakt jämför hela erbjudandet. Senaste jämför paket, arkitektur och källa, inte versionen |
| **K04, K07** | Behållna, skärpta | Se K12 och K15. Undantag är de som gällde vid start |
| **K05** | Behållen, utökad | Se K14 |
| **K06, K08, K09, K10** | Behållna | Oförändrat beteende. K10 gäller även de nya felkoderna |
| **K11** | Genomförd | En Windowsuppdatering jämförs på UpdateID och revision. Ordningen på KB-numren spelar ingen roll, och poster utan KB hanteras. Ett undantaget KB gäller hela uppdateringen |
| **K12** | Genomförd | Alla piloter prövas i samma transaktion. Hela hosten ska vara i vila i alla kanaler, och inventeringen ska ha börjat efter senaste ändringen. En oanvänd reservation släpper efter två minuter |
| **K13** | Genomförd | Källan ingår i beställningen och kontrolleras vid erbjudande, hämtning, omförsök och start |
| **K14** | Genomförd | Ett jobb som kan återgå till väntan behåller sin plats bland de 100. En äldre, för lång kö betas av utan bortfall |
| **K15** | Genomförd | Agenten listar varje ändrat paket. Piloten godkänns bara om listan är komplett och inventeringen visar samma sak |

Värdena för återförsök är oförändrade. Inga nya återförsök för namngivna DNF-, APK- eller WinGet-jobb. Guard är oförändrad byte för byte (`logs/guard-binary.txt`).

## Fel som proven hittade

| Fel | Rättning |
|---|---|
| Agentens ändringslista följde inte med i det sista steget till servern | Skickas nu med, provat med riktig agent och server |
| DNF 4 kunde visa arkivdata som var två dagar gammal i inventeringen | Varje sökning hämtar ny data |
| DNF 4 visade bara det sista av flera arkiv med samma version | Alla tas med |
| DNF 5 kände inte igen de senaste versionerna | Rättat format |
| Efter agentuppgradering saknade gammal inventering källans avtryck | Servern begär en ny inventering |

## Ändrade förväntningar i gamla tester

| Test | Före | Nu | Varför |
|---|---|---|---|
| K03-T3 och labbets `exact-version` på Alpine | *Patches* erbjuder ingen beställning | Senaste erbjuds, exakt nekas | Uppdraget |
| Sidans text för beställning | En text för visade erbjudanden | En text per val | Uppdraget |
| K02-T1, T2 och T5, lagrad avsikt | Bara version | Version och källa | K13 |
| K04, omstart av pilot | Räckte att hosten startat om | Inventeringen ska också ha börjat efteråt | K12 |
| K04 och K07, pilot för alla uppdateringar | Texten i `installed` räckte | Komplett ändringslista krävs. Fallet där agentens *noop* utan lista släppte piloten är nu ett nekande fall | K15 |
| `schedule-claim`, Windowspilot | Agenten i testet saknade lista | Den skickar lista, som agent 3.4.1 gör | K15 |
| K05 | Plats blev fri när jobbet hämtades | Plats blir fri när jobbet slutar | K14 |
| `lab/server/upgrade.py` | Testagenten skickade ingen källa | Den skickar källa, som agent 3.4.1 gör | K13 |
| Databastestet | Schema 2 | Schema 3 | Migrationen |
| Modellen | Kontroll var fjärde steg | Kontroll efter varje steg, även avsikt, källa och reserverad plats. Kontroller har bara tillkommit | Testplanen |

Inga säkerhetsfall är borttagna.

## Skyddade filer som ändrats

- `agents/go/jobstate_test.go`
- `agents/go/latest_test.go`
- `agents/go/local_policy_test.go`
- `agents/windows/go/job/busy_test.go`
- `agents/windows/go/job/job_test.go`
- `lab/README.md`
- `lab/common.py`
- `lab/linux/cases.py`
- `lab/server/upgrade.py`
- `release/ci-contract.json`
- `scripts/agent-container.test.py`
- `scripts/browser-check.mjs`
- `scripts/database.test.mjs`
- `scripts/job-queue.test.mjs`
- `scripts/release-gate.test.py`
- `scripts/schedule-claim.test.mjs`
- `scripts/windows-busy.test.ps1`

I `release/ci-contract.json` är fyra minimiantal **höjda**: Nodesviten 215 → 240, Linuxagenten 61 → 72 och `patch-exact` 37 → 43 på amd64 och arm64. Inget är sänkt, och inget arbetsflöde är ändrat. **Ändringen kräver en ny `PATCHPLAN_POLICY_REVISION`, som bara du sätter.** Riskplan: `logs/risk-plan.txt`.

Inga beroenden eller basimager är ändrade.
