# Migration och återgång

## Uppgradera

1. Beställ inga nya jobb. Låt pågående bli klara. Väntande får ligga kvar.
2. Ta en backup och uppgradera **servern först**. Den skriver en kontrollerad kopia och migrerar sedan till schema 3 i en transaktion.
3. Uppgradera en Linuxhost och en Windowshost och prova. Ta sedan resten.

| Före | Efter |
|---|---|
| Schema med paketnamn | **Exakt.** Varje körning binds till det som hosten erbjuder när den börjar, som förut |
| Schema utan paketnamn | Alla |
| Beställning från *Patches* | Exakt |
| Väntande, reserverade och pågående jobb | Behåller avsikt, köplats, försök och deadline |
| Exakt Linuxjobb utan sparad källa, inte påbörjat | Källan läggs till om versionen är oförändrad |
| Exakt Linuxjobb utan sparad källa, redan försökt | Avslutas som `CANDIDATE_UNCLEAR` och ska granskas |
| Pilot utan sparat bevis | Godkänns inte. Utrullningen pausas senast vid deadline |

**Vill du att ett gammalt schema ska ta senaste versionen:** redigera det och välj *Latest allowed version*. Uppgradera hostens agent först. På Alpine är det nödvändigt för scheman med paketnamn.

## Gå tillbaka till 3.4.0

1. Beställ inget mer, avbryt det som väntar och låt pågående bli klara.
2. Ta bort `busyRetries` ur policyfilen.
3. Följ `source/docs/MAINTENANCE.md`, *Go back over a database schema*. **Lägg aldrig tillbaka kopian `before-schema` för hand.** Gamla jobb skulle då starta igen.
4. Efteråt är väntande jobb avbrutna, pågående okända och alla scheman avstängda. Jämför med hostarna och slå på schemana ett i taget.

3.4.0 vägrar starta på schema 3 och ändrar då inget. Agent 3.4.1 fungerar mot server 3.4.0. Radera aldrig journal, lås eller Guards filer på en host.

## Provat

| | Logg |
|---|---|
| 3.4.0 → 3.4.1 → 3.4.0 → 3.4.1 med riktiga servrar i container | `logs/upgrade-3.4.0-3.4.1.txt` |
| Kö, reservation, omförsök och pågående jobb från b396d1c | `logs/upgrade-b396d1c.txt` |
| Databaser från de fyra tidigare kandidaterna | `logs/rc-databases.txt` |
| Avbruten migrering | `logs/server-upgrade.txt` |
