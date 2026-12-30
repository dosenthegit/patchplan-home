# Patchplan Home 3.4.1 – förenklad paketinstallation

| | Commit | Träd |
|---|---|---|
| **HEAD**, gren `release/3.4.1-latest` | `b55b5e7197b2131233bb5ec4b449226b68d0128e` | `424108e86f0423b91bec994f4fa2d978324a0efe` |
| Baseline | `b396d1c1add145624cf28faabfb86920a931e528` | `734db6c97b319fa29ed3d222f956d362eb39cad9` |

13 nya commits. Ingenting är pushat, sammanslaget, taggat eller publicerat. Policyrevisionen är inte ändrad.

| Fas | Omdöme |
|---|---|
| **Lokal kodgranskning** | **GO** att börja granska |
| **Pull request och GitHub CI** | GO att påbörja. Inte kört, kräver att du pushar |
| **Nativ acceptans** | **NO-GO** tills `BLOCKERS.md` är genomförd |
| **Produktion** | **NO-GO** |

## Vad som är nytt

1. **Tre avsikter:** senaste tillåtna version (standard för nya namngivna jobb), exakt version och alla uppdateringar. Valet sparas med schemat och varje körning, skickas till agenten och kontrolleras där igen.
2. **Senaste tillåtna** får vara nyare än det sidan visade. Annan källa, arkitektur eller produkt stoppar jobbet före start.
3. **Alpine tar valda paket igen**, som senaste tillåtna. `/etc/apk/world` och lås ändras aldrig. Exakt version nekas fortfarande där.
4. **Gamla scheman och jobb är fortfarande exakta.** Bara en person kan byta till senaste.
5. **Resultat per paket.** Ett delresultat blir *Action required* med lista och körs aldrig om av sig självt.
6. **K11–K15** är genomförda.

## Prov

| Grupp | Fall | Alla rader PASS | Har minst en BLOCKED rad |
|---|---|---|---|
| Ursprungliga 75 | 75 | 63 | 12 |
| X-01–X-10 | 10 | 2 | 8 |
| A, B och C (68) | 68 | 46 | 22 |
| K01–K03 (15) | 15 | 11 | 4 |
| Nya N01–N25 | 25 | 11 | 14 |

Inget FAIL. *BLOCKED* betyder att det nativa provet inte är kört. Samma fall kan ha gröna rader för server, enhetstest eller riktig pakethanterare i `TESTJOURNAL.csv`. **De 20 tidigare blockerade fallen är fortfarande blockerade.**

- Hela Nodesviten: 290 tester, även demo och SMTP, i Europe/Stockholm (`logs/node-all.tap`). Samma svit i UTC ingår i `logs/rapid.txt`.
- 31 testfamiljer i `rapid-ci` i en ren klon.
- 283 planterade fel, ett i taget. Testerna upptäckte alla. 19 andra är utelämnade, eftersom ändringen inte ger någon skillnad som ett test kan se. De står sist i `logs/planted-faults.txt`.
- Senaste och exakt med riktiga APT, DNF 4, DNF 5, Zypper och APK 2.14 och 3.0 (`logs/real-managers.txt`, `logs/real-managers-exact.txt`).

## Granska särskilt

1. **`agents/go/latest.go`**, ny. Agenten söker själv, kontrollerar hela urvalet och källan, och installerar sedan exakt den version den just hittade. APK får namn, men först frågas APK vad det skulle göra.
2. **Källans fingeravtryck.** En källa känns igen på adressen, inte bara på namnet. Byter hosten spegel medan ett jobb väntar nekas det med `SOURCE_CHANGED`.
3. **DNF läser arkiven en gång till** och kan inte låsas till ett visst. Källan kontrolleras därför före och efter. Stämmer den inte efteråt blir det `SOURCE_NOT_CONFIRMED`, aldrig *installed*.
4. **DNF 4 kan utföra en del av ett jobb.** Det finns inget val i DNF 4 som hindrar det. Resultatet är `PARTIAL_RESULT`.
5. **Databasen har schema 3.** Se `MIGRATION-ROLLBACK.md`.
6. **Piloter för alla uppdateringar eller senaste kräver agent 3.4.1**, eftersom äldre agenter inte listar vad de ändrat.

## Läs vidare

`IMPLEMENTATION-REPORT.md` · `PLATFORM-SUPPORT.md` · `MIGRATION-ROLLBACK.md` · `RELEASE-NOTES.md` · `BLOCKERS.md` · `GITHUB-IMPORT.md` · `TESTJOURNAL.csv` · `logs/INDEX.md`
