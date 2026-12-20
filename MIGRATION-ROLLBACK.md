# Patchplan Home 3.3.0 – migrering och rollback

Gäller endast Patchplan Home Edition. **3.3.0 är en utvecklingskandidat – EJ RELEASEGODKÄND.** Patchplan Home 3.2.3 är fortfarande officiell baseline. Instruktionerna beskriver hur releasen är byggd för att användas. Ingenting här har utförts mot produktionssystem.

## 1. Ordning

1. **Releasebyggaren** skapar nyckeln (en gång), bygger och signerar agentpaketen och publicerar release trust-bladet genom en oberoende kanal (avsnitt 2).
2. **Servern** säkerhetskopieras och uppgraderas till 3.3.0 med de signerade paketen (avsnitt 3).
3. **Varje värd** migreras lokalt till agent 3.2.0 (avsnitt 4). Mellan steg 2 och 3 rapporterar äldre agenter inventering, men de får inga underhållsjobb (H-09).

Säkerhetskopiera före varje steg. Använd aldrig `docker compose down -v`.

## 2. Releasenyckel, signering, verifiering och rotation

Den privata nyckeln får aldrig ligga i repot, serverimagen eller agentpaketet. `build.py` vägrar en nyckel som ligger inne i källträdet.

### 2.1 Generera nycklarna (en gång, på en separat och skyddad maskin)

Två nycklar med olika roller behövs:

- **releasenyckeln** signerar paket och index;
- **acceptansnyckeln** signerar granskad testevidens (`docs/RELEASE-ACCEPTANCE.md`).

Gaten nekar om nycklarna är samma.

```bash
(cd tools/release-sign && go build -trimpath -o ~/release-sign .)
install -d -m 700 ~/keys
~/release-sign keygen ~/keys/patchplan-home-release.pem       # PKCS#8 PEM, rättighet 0600
~/release-sign keygen ~/keys/patchplan-home-acceptance.pem
read -r RELEASE_KEY_ID RELEASE_PUBKEY < <(~/release-sign pubkey ~/keys/patchplan-home-release.pem)
read -r ACCEPTANCE_KEY_ID ACCEPTANCE_PUBKEY < <(~/release-sign pubkey ~/keys/patchplan-home-acceptance.pem)
echo "release key $RELEASE_KEY_ID, acceptance key $ACCEPTANCE_KEY_ID"
```

Nyckel-ID är de första 16 hex-tecknen av SHA-256 över den publika nyckeln. Förvara de privata nycklarna offline och säkerhetskopiera dem krypterat. Tappas releasenyckeln bort kan nya releaser bara bli betrodda via `trust add-local` på varje värd (avsnitt 2.5).

### 2.2 Bygga och signera

Bygg från en ren checkout av den commit som ska releasas:

```bash
test -z "$(git status --porcelain --untracked-files=no)" && RELEASE_COMMIT=$(git rev-parse HEAD)
docker build --target go-agent -t pph-go .                    # Go 1.27.5, kör även Go-testerna
id=$(docker create pph-go); docker cp "$id":/out ./bin-home; docker rm "$id"
PATCHPLAN_RELEASE_KEY=~/keys/patchplan-home-release.pem PATCHPLAN_RELEASE_PUBKEY="$RELEASE_PUBKEY" \
  PATCHPLAN_RELEASE_SIGN_TOOL=~/release-sign python3 packaging/build.py . bin-home release-packages
```

Det här händer i bygget:

- Varje paket-ZIP får en `release.json` med produkt, edition, plattform, arkitektur, version och, per fil, namn, storlek och SHA-256. Manifestet är kanonisk JSON med sorterade nycklar, utan mellanslag och med bara heltal. Paketet får också `release.sig` med Ed25519-signaturen.
- Varje paket innehåller exakt filerna i `packaging/release-contents.json`.
- `RELEASE-INDEX.json` och `RELEASE-INDEX.sig` täcker alla paket och launchers.
- `RELEASE-STATUS` blir `SIGNED`.
- `RELEASE-TRUST.txt` innehåller nyckel-ID, publik nyckel och SHA-256 för varje launcher och varje paket.
- Bygget kontrollerar att den privata nyckeln stämmer med `PATCHPLAN_RELEASE_PUBKEY` och vägrar annars.

### 2.3 Signeringskontroll (ingen releaseacceptans)

```bash
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --scope signing
~/release-sign verify "$RELEASE_PUBKEY" release-packages/RELEASE-INDEX.json release-packages/RELEASE-INDEX.sig
```

Signeringskontrollen visar att releaseuppsättningen är komplett, signerad och konsekvent (K-06). Den visar inte att releasen är testad, och den räcker aldrig för ett releasegodkännande.

### 2.4 Fullständig releaseacceptans

Fyra saker krävs:

- att basbilderna i förrådets committade `Dockerfile` är digest-pinnade (avsnitt 3 i `docs/RELEASE-ACCEPTANCE.md`). `--dockerfile` måste peka på just den filen, och den måste vara identisk med versionen i `RELEASE_COMMIT`;
- att evidens med PASS finns för varje obligatoriskt testfall på varje obligatorisk plattform, framtagen enligt `ACCEPTANCE-TEST-PLAN.md` och signerad med acceptansnyckeln efter granskning (schema `patchplan-home-acceptance-evidence-v2`);
- att server-imagen är byggd med `PATCHPLAN_PACKAGES=prebuilt` och releasenyckeln som enda build-argument, utan extra byggkontexter, och att byggmetadata, OCI-manifest/-index och Trivy-rapporten för exakt den imagen ligger i evidensen (`docs/RELEASE-ACCEPTANCE.md` avsnitt 4.4);
- att gaten körs från en ren checkout av `RELEASE_COMMIT`.

```bash
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --dockerfile Dockerfile \
  --evidence evidence --evidence-pubkey "$ACCEPTANCE_PUBKEY" --git-commit "$RELEASE_COMMIT"
```

Alla argument är obligatoriska. Vid PASS skriver gaten ut den godkända image-referensen med manifestdigest och image-ID. Driftsätt just den digesten (`image: <repo>@sha256:…` i compose), inte en tagg. 3.3.0 nekas i dag, och det är avsiktligt: basbilderna är inte pinnade, native-evidensen saknas och paketen är inte signerade med ägarens nyckel (se TEST-MATRIX).

Evidens som spelats in i det äldre schemat v1 (före K-13) godtas inte och måste spelas in på nytt. Produktdata, konfiguration, databas och agenter berörs inte av schemabytet; det gäller bara releaseprocessens evidens.

### 2.5 Publicera release trust-bladet

Publicera `RELEASE-TRUST.txt` och acceptansnyckelns ID genom en kanal som Home-servern inte styr, till exempel en separat webbplats, ett signerat e-postmeddelande eller ett internt wikisystem med egen behörighet. Administratören jämför launcherns SHA-256 i GUI-kommandot med bladet innan kommandot körs. Det är det enda förtroendebeslutet, eftersom launchern bär nyckeln och verifieraren.

### 2.6 Rotation och kompromettering

En rotation är ett kanoniskt JSON-dokument som signeras med en nyckel som redan är betrodd. Guard verifierar det lokalt (`rotation-verify`). Sekvensnumret måste vara högre än trust store:ns, och högst 8 nycklar tillåts.

```bash
read -r NEW_KEY_ID NEW_PUBKEY < <(~/release-sign keygen ~/keys/patchplan-home-release-2.pem)
python3 -c 'import json,sys; sys.stdout.write(json.dumps({"add":[{"id":sys.argv[1],"publicKey":sys.argv[2]}],"edition":"home",
  "product":"patchplan-home","remove":[],"schema":"patchplan-home-key-rotation-v1","sequence":1,"signedBy":sys.argv[3]},
  sort_keys=True,separators=(",",":")))' "$NEW_KEY_ID" "$NEW_PUBKEY" "$RELEASE_KEY_ID" > rotation.json
~/release-sign sign ~/keys/patchplan-home-release.pem < rotation.json > rotation.sig
```

Dokumentet måste vara byte för byte kanoniskt: sorterade nycklar, inga mellanslag och ingen avslutande radbrytning. Verktyget vägrar annars. Kör sedan på varje värd:

```bash
sudo patchplan-home-maint trust rotate rotation.json rotation.sig
```

```powershell
& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation TrustRotate -Statement rotation.json -Signature rotation.sig
```

Ta bort den gamla nyckeln med en senare rotation när alla värdar har den nya. Den rotationen har `"remove":["<gammalt id>"]`, ett högre `sequence` och signeras med den nya nyckeln.

**Om den gamla nyckeln kan vara komprometterad:** använd inte rotation, eftersom angriparen också kan signera rotationer. Jämför den nya nyckeln mot ett nytt, oberoende publicerat blad och lägg in den lokalt på varje värd med `trust add-local --key "$NEW_PUBKEY"` eller `-Operation TrustAddLocal -Key <ny publik nyckel>`. Ta därefter bort den gamla nyckeln med en rotation som signeras av den nya nyckeln.

## 3. Uppgradera servern från 3.2.3

1. **Säkerhetskopiera** volym och konfiguration och kontrollera säkerhetskopian (K-09). Använd den befintliga 3.2.3-imagen, så att ingen extern image behöver hämtas:

   ```bash
   project=$(docker compose config --format json | python3 -c 'import json,sys;print(json.load(sys.stdin)["name"])')
   volume=${project}_home-data
   docker volume inspect -f '{{index .Labels "com.docker.compose.project"}} {{index .Labels "com.docker.compose.volume"}}' "$volume"   # ska visa: <projekt> home-data
   docker compose stop workspace
   docker run --rm --network none --user 0:0 --entrypoint sh -v "$volume":/data:ro -v "$PWD":/backup patchplan-home:3.2.3 \
     -c 'tar -C /data -czf /backup/home-data-3.2.3.tgz .'
   sha256sum home-data-3.2.3.tgz > home-data-3.2.3.tgz.sha256
   tar -tzf home-data-3.2.3.tgz | grep -qx './patchplan-home.sqlite' && echo 'backup contains the database'
   install -d -m 700 /säker/plats/home-3.2.3 && cp -a .env home-data-3.2.3.tgz home-data-3.2.3.tgz.sha256 /säker/plats/home-3.2.3/
   [ -d secrets ] && cp -a secrets /säker/plats/home-3.2.3/
   ```

   Om ett kommando misslyckas ska du stoppa och inte gå vidare. Inget fel döljs.

2. **Ersätt källfilerna** med 3.3.0. Behåll `.env`, projektnamnet och volymen.
3. **Välj backend-transport.** Det är nytt och obligatoriskt.

   | Drift | Inställning |
   |---|---|
   | Proxy på samma värd (standard) | `PATCHPLAN_BACKEND_TRANSPORT=loopback-proxy`, `PATCHPLAN_LISTEN_IP=127.0.0.1` |
   | Synology eller annan proxy över LAN | `compose.home-https.yaml` med `PATCHPLAN_TLS_DIR`. Certifikatet ska täcka `PATCHPLAN_ORIGIN`, och proxyn verifierar det. |
   | Dedikerat, isolerat segment (uttryckligt val med risk) | `PATCHPLAN_BACKEND_TRANSPORT=isolated-http`, `PATCHPLAN_TRUSTED_PROXIES=<proxy>/32` |

   Lägg dessutom in en DOCKER-USER-regel eller motsvarande (README, *Docker och brandvägg*).
4. **Lösenord som filer** (rekommenderas): `docker compose -f compose.yaml -f compose.secrets.yaml …` med `secrets/home-password` (0600). Befintliga miljövariabler fungerar fortfarande, men servern varnar vid start.
5. **Bygg med de signerade paketen.** Kopiera `release-packages/` till källträdet och kör:

   ```bash
   docker compose build --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY=<publik nyckel> workspace
   docker compose up -d --no-build
   docker compose logs --tail 60 workspace     # "Patchplan backend transport: …", inga PPH_SECURITY-varningar
   ```

6. **Kontrollera** att `/login` svarar via proxyn och att en förfalskad header ger 403 (README, *Nätgräns och transport*). Kontrollera att Agent status visar *Update required · Inventory only* för 3.1.x-värdar och att GUI:t inte visar varningen för osignerat bygge.

Databasen får två nya kolumner (`schedule_result.late_report`, `schedule_runner.local_hold`). Inget tas bort och inga data skrivs om.

## 4. Migrera värdar från 3.2.3 (agent 3.1.x) till 3.2.0

Agenten ska vara ledig. Sparade journaler bevaras och hanteras av den nya agenten före nya jobb.

### Linux

1. Kopiera installationskommandot från Agent status och jämför launcherns SHA-256 med trust-bladet.
2. Kör kommandot. Launchern hämtar och verifierar paketet (signatur, alla filer, edition, arkitektur, ingen downgrade) innan någon paketkod körs. Den visar sedan nyckel-ID, som du skriver in för att etablera `/etc/patchplan-home-release-trust`.
3. Välj **1) Migrate** och skriv `UPGRADE`. Paketets `setup.sh` verifierar paketet en gång till och kör sedan den transaktionella uppgraderingen: säkerhetskopia, markör, filbyte, verifiering. Därefter installeras `patchplan-home-maint`.
4. Kontrollera resultatet:

   ```bash
   sudo patchplan-home-maint status
   ```

   Agent status ska visa 3.2.0, Guard 3.2.0 och *Up to date*.

### Windows

1. Jämför launcherns SHA-256 och kör kommandot i förhöjd 64-bitars PowerShell.
2. Välj **2) Upgrade** och skriv `UPGRADE`. Båda kanalerna (Windows Update och WinGet) delar Guard och uppgraderas tillsammans.
3. Kontrollera resultatet med `& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Status`.

### Om något avbryts

- **Strömavbrott eller krasch under uppgraderingen:** uppgraderingsmarkören blir en lokal spärr (`UPGRADE_INCOMPLETE`). Kör `sudo patchplan-home-maint repair` (Linux) eller `-Operation RecoverUpgrade` följt av `-Operation Repair` (Windows). Den registrerade säkerhetskopian återställs, och bara filer vars SHA-256 matchar det som registrerades används.
- **Misslyckad verifiering:** installationen lämnas oförändrad.
- **En spärr efter migreringen** (`OUTCOME_UNKNOWN`, `JOURNAL_QUARANTINED`): kontrollera paketstatus lokalt och häv spärren med `release-hold <KOD>` eller `-Operation ReleaseHold`. Servern kan inte häva den.

## 5. Senare uppgraderingar (från 3.2.0)

```bash
sudo patchplan-home-maint upgrade --download        # eller --zip <verifierad fil>
```

```powershell
& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Upgrade -Download -Channel windows-update
```

Bara en nyare release som är signerad med en lokalt betrodd nyckel accepteras. Servern kan inte utlösa en uppgradering.

## 6. Rollback

### 6.1 Värd (agent)

```bash
sudo patchplan-home-maint rollback                                                      # Linux
```

```powershell
& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Rollback        # Windows, båda kanalerna
```

Båda går ett steg tillbaka till den release som den senaste lyckade uppgraderingen sparade (`/var/lib/patchplan-home-maint/previous` respektive `Guard\previous-release`). En uppgradering som misslyckas återställs automatiskt, och en avbruten uppgradering eller rollback återställs med `repair` eller `-Operation RecoverUpgrade`.

- Rollbacken verifierar den sparade releasen mot den lokala trust store innan den återställs. En manipulerad säkerhetskopia nekas.
- Policy, token, Guard-identitet, replay-markörer, journaler och spärrar bevaras. Ingen rollback aktiverar jobb igen.
- Det finns bara ett steg tillbaka, och den sparade releasen förbrukas.
- Varje sparad fil måste stämma med den föregående godkända releasens manifest, och Guard-policyn får bara skilja sig i release-pinnen. Rollbacken ändrar alltså aldrig lokala rättigheter.
- Båda kanalerna måste vara lediga. Ingen installation avbryts.
- Rollback till en release från före 3.3.0 (3.1.x, utan lokalt underhållsverktyg och signatur) nekas på båda plattformarna. Avinstallera och installera om i stället (avsnitt 8).
- Windows-rollbacken är implementerad men inte körd (BLOCKED, ingen Windows).

### 6.2 Server (K-09)

En rollback av servern återställer säkerhetskopian från före uppgraderingen till en **ny, separat volym**. Den befintliga volymen lämnas orörd tills återställningen har verifierats. Ingenting raderas i en volym som används, så inga dolda filer från den nyare versionen kan ligga kvar, och fel volym kan inte rensas.

```bash
set -euo pipefail
project=$(docker compose config --format json | python3 -c 'import json,sys;print(json.load(sys.stdin)["name"])')
current=${project}_home-data
restore=${project}_home-data-restore-$(date -u +%Y%m%dT%H%M%SZ)
# 1. Verifiera säkerhetskopian innan något ändras.
sha256sum -c home-data-3.2.3.tgz.sha256
tar -tzf home-data-3.2.3.tgz | grep -qx './patchplan-home.sqlite'
# 2. Återställ till en ny, tom volym (aldrig till den som används).
docker volume create --label patchplan.restore-of="$current" "$restore"
docker run --rm --network none --user 0:0 --entrypoint sh -v "$restore":/data -v "$PWD":/backup:ro patchplan-home:3.2.3 \
  -c 'test -z "$(ls -A /data)" && tar -C /data -xzf /backup/home-data-3.2.3.tgz && chown -R 1000:1000 /data'
# 3. Kontrollera databasen i den nya volymen.
docker run --rm --network none --entrypoint node -v "$restore":/data:ro patchplan-home:3.2.3 \
  -e 'const {DatabaseSync}=require("node:sqlite");const r=new DatabaseSync("/data/patchplan-home.sqlite",{readOnly:true}).prepare("PRAGMA integrity_check").get();if(r.integrity_check!=="ok")process.exit(1);console.log("integrity ok")'
# 4. Stoppa 3.3.0 (aldrig med -v). Den gamla volymen finns kvar.
docker compose down
```

Checka sedan ut 3.2.3-källan och starta den mot den återställda volymen med en lokal override-fil, `compose.restore.yaml`, som inte committas:

```yaml
volumes:
  home-data:
    external: true
    name: <projekt>_home-data-restore-<tid>
```

```bash
docker compose -f compose.yaml -f compose.restore.yaml up -d --no-build
docker compose -f compose.yaml -f compose.restore.yaml logs --tail 60 workspace
```

Behåll `<projekt>_home-data` (3.3.0-data) tills 3.2.3 har verifierats och en ny säkerhetskopia har tagits. Om rollbacken misslyckas återgår du till 3.3.0 med den orörda volymen utan override-filen. Ta bort den gamla volymen först när du uttryckligen har beslutat det: `docker volume rm <projekt>_home-data`.

Konsekvenser som du måste väga in:

- **Data efter säkerhetskopian försvinner ur servern.** Det gäller resultat, rapporter, nya scheman och nya registreringar.
- **Agenttoken.** Servern får tillbaka de token som fanns när säkerhetskopian togs. Värdar som registrerades efter den är okända och måste registreras om. Token som återkallades efter säkerhetskopian blir giltiga igen i 3.2.3-databasen. Återkalla dem på nytt i GUI:t direkt efter starten, eller återkalla alla och registrera om värdarna.
- **Lokala spärrar.** Spärrar på värdarna finns kvar och kan inte hävas från servern, varken 3.2.3 eller 3.3.0. De hävs lokalt med `release-hold` / `ReleaseHold`.
- **Redan migrerade agenter (3.2.0).** De behåller sin trust store och sina lokala verktyg. Mot en 3.2.3-server stöds de inte (`docs/COMPATIBILITY.md`), och 3.2.3-serverns paket är osignerade, så 3.3.0-verktygen vägrar installera dem.
- **Rekommendation.** Åtgärda felet framåt i stället för att rulla tillbaka servern när värdar väl har migrerats.

### 6.3 Återställa en ögonblicksbild (3.3.0)

Använd README, avsnittet *Återställa en säkerhetskopia*.

- `--tokens=revoke` ersätter alla agenttoken, och varje värd registreras om med en ny engångskod. Värdens lokala Guard, policy, journaler och replay-skydd bevaras.
- `--tokens=keep` behåller bara de token som fortfarande finns i den nuvarande databasen för samma host och kanal. Återkallade token blir aldrig giltiga igen. Utan läsbar nuvarande databas nekas `keep`.
- Planer och rapportutskick pausas i den återställda databasen. Väntande jobb avbryts och pågående jobb blir `unknown`, så ingen värd frigörs av en återställning. En 404 på ett resultat efter restore arkiveras lokalt med diagnostik (N-08).

## 7. Återregistrering

1. Lägg till eller behåll värden i Host inventory och skapa en ny engångskod för rätt kanal.
2. Kör installationskommandot.
   - På Linux väljer du RECOVER om de tidigare lokala rättigheterna ska behållas, annars CLEAN.
   - På Windows visas RECOVER eller CLEAN efter den verifierade hämtningen om Guard finns kvar.
3. Radera aldrig Guard, replay-markörer, trust store eller journaler för att tvinga fram en installation.

## 8. Avinstallation (offline)

```bash
sudo patchplan-home-maint uninstall            # --full flyttar Guard till skyddad historik efter sista kanalen
```

```powershell
& 'C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1' -Operation Uninstall -Channel winget [-Full]
```

Avinstallationen nekar under en möjlig pågående mutation och dödar aldrig pakethanteraren. Inaktiv jobbevidens sparas som `retained-<tid>-*.json` på Linux och i `Guard\retained-*` på Windows. Guard och trust store bevaras. Återkalla därefter token eller bekräfta borttagningen i GUI:t.

## 9. Kontrollista efter migrering

- [ ] `RELEASE-STATUS` är `SIGNED` och GUI:t visar ingen varning för osignerat bygge.
- [ ] Trust-bladet är publicerat utanför servern, och launcherns SHA-256 stämmer.
- [ ] Servern loggar vald backend-transport. En förfalskad header ger 403, och direkt LAN-åtkomst till backend är blockerad.
- [ ] Varje värd visar agent 3.2.0, Guard 3.2.0 och *Up to date*. Ingen värd står kvar på *Inventory only*.
- [ ] `patchplan-home-maint status` eller `Maint-Windows -Operation Status` visar ingen spärr, eller en spärr som du har förstått.
- [ ] En ny ögonblicksbild har tagits efter migreringen.
