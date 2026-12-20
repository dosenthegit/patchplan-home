# Patchplan Home Edition 3.3.0

Home är ett fristående projekt för egen drift. Server och agenter byggs ihop i en lokal Docker-image. Installera aldrig Home i en Enterprise-stack, använd aldrig Enterprise-databasen eller agentfilerna från Enterprise.

**3.3.0 är en utvecklingskandidat – EJ RELEASEGODKÄND.** Patchplan Home 3.2.3 är fortfarande officiell baseline. Se `IMPLEMENTATION_STATUS.md` för läget och `docs/` för säkerhetsmodell och kompatibilitet.

Versioner: server 3.3.0, agentpaket 3.2.0, Linux- och Windows-agent 3.2.0, Guard 3.2.0, agent-API 1 ([kompatibilitet](docs/COMPATIBILITY.md)).

## Server på Ubuntu med Dockhand och Synology

1. Lägg källkoden i exempelvis `/opt/hawser-stacks/patchplan-home`. Använd `compose.yaml` som stack i Dockhand.
2. För en ny installation, kopiera `.env.example` till `.env` (rättighet 600) eller konfigurera motsvarande miljövariabler i Dockhand. Ange ett unikt lösenord på minst 12 tecken, helst som fil (se *Lösenord som filer*). Sätt `PATCHPLAN_ORIGIN` till din publika HTTPS-adress, exempelvis `https://home.example.se`, och välj driftform för backend enligt *Nätgräns och transport* nedan. Servern startar inte utan ett uttryckligt val.
3. Konfigurera reverse proxy (till exempel Synology) med ett giltigt certifikat. Proxyn ska behålla Host, skicka exakt en `X-Forwarded-Proto: https`, vidarebefordra Authorization oförändrat och inte skicka en `X-Forwarded-Host` som skiljer sig från Host. Begränsa åtkomsten till den publicerade porten med en regel som verkligen gäller för Docker (se *Docker och brandvägg*). UFW ensamt räcker inte.
4. Bygg och starta. För drift används signerade agentpaket (se *Signerade agentpaket*):

```bash
docker compose build --build-arg PATCHPLAN_PACKAGES=prebuilt --build-arg PATCHPLAN_RELEASE_PUBKEY=<publik nyckel> workspace
docker compose up -d --no-build
docker compose ps
docker compose logs --tail 60 workspace
```

Image-bygget kör alla Node-, Python- och Go-testsviter. Slutbilden kan bara byggas om alla sviter passerar. Utan `PATCHPLAN_PACKAGES=prebuilt` bygger imagen egna agentpaket som är märkta `UNSIGNED-DEVELOPMENT`. Sådana paket kan inte installeras, och GUI:t visar en varning. Servern behöver ingen signeringsnyckel och ingen Docker-socket. Containern har standardgränser för minne och CPU (`PATCHPLAN_MEMORY_LIMIT`, standard 2g; `PATCHPLAN_CPU_LIMIT`, standard 2).

### Nätgräns och transport (3.3.0)

En HTTPS-adress i `PATCHPLAN_ORIGIN` bevisar inte att trafiken till servern är krypterad. Servern klassar därför varje anrop efter hur det faktiskt kom fram. Den nekar en https-adress som nås utan TLS och tror bara på vidarebefordrade headers (`Forwarded`, `X-Forwarded-*`) från uttryckligt konfigurerade proxyadresser. Det finns ingen tyst reserv till klartext: driftformen måste väljas.

| Driftform | Inställning | När |
|---|---|---|
| TLS hela vägen (rekommenderas över LAN) | `compose.home-https.yaml`, certifikatet ska täcka origin. Proxyn ansluter med HTTPS till backend och verifierar certifikatet. `PATCHPLAN_TRUSTED_PROXIES` är valfri och anger proxyns adress för klientadress och per-källa-begränsning. | Proxy på en annan maskin, till exempel Synology, över ett delat LAN |
| Lokal proxy på samma host (standard) | `PATCHPLAN_LISTEN_IP=127.0.0.1`, `PATCHPLAN_BACKEND_TRANSPORT=loopback-proxy`. Endast containerns gateway, som Docker vidarebefordrar hostlokal trafik genom, får ansluta. `PATCHPLAN_TRUSTED_PROXIES` ersätter gatewayen om din Docker-konfiguration skiljer sig. | Proxyn kör på Ubuntu-VM:en |
| Isolerat HTTP-backendnät (uttryckligt val) | `PATCHPLAN_BACKEND_TRANSPORT=isolated-http`, `PATCHPLAN_TRUSTED_PROXIES=<proxyns IP>/32`, `PATCHPLAN_LISTEN_IP=<adress i backendnätet>`. Endast proxyn får ansluta. | Endast ett dedikerat segment utan andra värdar. **Risk:** lösenord, sessionskakor och agenttokens går okrypterat över segmentet. |

`PATCHPLAN_HOME_ALLOW_HTTP=true` är bara ett testläge och får inte användas i drift.

Kontrollera efter driftsättning, från en annan LAN-värd:

```bash
curl -m 5 -sS -o /dev/null -w '%{http_code}\n' http://<vm-adress>:8089/healthz                         # ska inte nås (brandvägg) eller ge 403
curl -m 5 -sS -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-Proto: https' http://<vm-adress>:8089/   # förfalskad header: 403
curl -sS -o /dev/null -w '%{http_code}\n' https://home.example.se/login                                  # via proxyn: 200
```

Agenterna verifierar alltid serverns certifikat mot systemets förtroendelager. Det finns ingen inställning som stänger av kontrollen.

### Lösenord som filer (N-11)

Miljövariabler syns för alla som kan köra `docker inspect` på hosten. Lägg därför lösenord i filer:

```bash
install -d -m 700 secrets
printf '%s' 'ett långt unikt lösenord' > secrets/home-password && chmod 600 secrets/home-password
docker compose -f compose.yaml -f compose.secrets.yaml up -d
```

`PATCHPLAN_HOME_PASSWORD` och `PATCHPLAN_SMTP_PASSWORD` fungerar fortfarande för befintliga installationer. Servern varnar då vid start. För SMTP används `PATCHPLAN_SMTP_PASSWORD_FILE` på samma sätt.

### Docker och brandvägg

Docker publicerar portar med egna regler (NAT och FORWARD) som utvärderas innan UFW:s regler. En UFW-regel på hosten begränsar därför normalt inte åtkomsten till en publicerad containerport. Använd en av följande:

- **iptables (Docker standard):** lägg regeln i kedjan `DOCKER-USER`, som Docker utvärderar före sina egna regler. Exempel, där endast proxyn 192.168.10.5 får nå port 8089:

  ```bash
  sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8089 --ctdir ORIGINAL ! -s 192.168.10.5 -j DROP
  sudo ip6tables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8089 --ctdir ORIGINAL -j DROP
  sudo netfilter-persistent save
  ```

  `--ctorigdstport` matchar den publicerade porten även efter att Docker skrivit om destinationen till containerns port 3000.
- **nftables-backend i Docker:** lägg en motsvarande regel i en egen tabell med hook `forward` och en prioritet före Dockers regler, och verifiera den med kontrollen ovan.
- **Nätbrandvägg** (router eller Synology) som bara släpper fram proxyn till VM:ens port.

TLS ersätter inte åtkomstbegränsning. Servern nekar dessutom i driftformerna `loopback-proxy` och `isolated-http` alla anslutningar som inte kommer från en konfigurerad proxy.

### Uppdatera servern från 3.2.3 (eller 3.0.x–3.2.x)

1. Säkerhetskopiera Home-datavolymen, `.env` och eventuella hemlighetsfiler. Använd aldrig `docker compose down -v`.
2. Ersätt källfilerna med 3.3.0 och behåll `.env`, Compose-projektnamnet och volymen.
3. Välj driftform: `PATCHPLAN_BACKEND_TRANSPORT=loopback-proxy` (standard i `compose.yaml`), `compose.home-https.yaml` för TLS hela vägen, eller `isolated-http` med `PATCHPLAN_TRUSTED_PROXIES`. En 3.2.3-konfiguration utan val startar inte. Det är avsiktligt.
4. Bygg med signerade paket och starta som ovan. Databasen uppgraderas automatiskt med två nya kolumner. Inget tas bort.
5. Befintliga agenter (3.1.x) fortsätter rapportera inventering, men servern ger dem inga underhållsjobb förrän värden har uppgraderats lokalt till agent 3.2.0 (se *Befintlig agent*). Planerade jobb väntar så länge och kan missa sitt startfönster. Uppgradera därför värdarna snart efter servern.

Återställning och rollback beskrivs i `MIGRATION-ROLLBACK.md` i leveransen.

### Återställa en säkerhetskopia

Ögonblicksbilder ligger i `/data/backups` (`patchplan-<tid>-<uuid>.sqlite`). Restore skriver alltid till en ny fil, `/data/restored.sqlite`, och kräver ett uttryckligt val för agenttoken:

```bash
docker compose exec workspace node backup.mjs <snapshot> --tokens=revoke   # alla agenter registreras om (rekommenderas efter intrång eller återkallade token)
# eller: --tokens=keep                                                    # token som fortfarande är giltiga i nuvarande databas behålls; återkallade eller bytta ersätts
docker compose stop workspace
docker compose run --rm --no-deps --entrypoint sh workspace -c \
  'set -e; cd /data; d=pre-restore-$(date +%s); mkdir "$d"; mv patchplan-home.sqlite* "$d"/; mv restored.sqlite patchplan-home.sqlite'
docker compose start workspace
```

`keep` jämför med den nuvarande databasen (`/data/patchplan-home.sqlite`) så att en token som återkallats efter ögonblicksbilden aldrig blir giltig igen. Finns ingen läsbar nuvarande databas, till exempel efter ett diskhaveri, nekas `keep` och bara `revoke` återstår. Planer och rapportutskick pausas i den återställda databasen, väntande jobb avbryts och pågående jobb markeras som okända. Den tidigare databasen ligger kvar i `pre-restore-<tid>/`. Sessioner avslutas när servern startas om. Återställningen loggas i säkerhetsloggen i den återställda databasen.

## Signerade agentpaket

Varje agentpaket innehåller `release.json` (kanoniskt manifest) och `release.sig` (Ed25519). Den privata nyckeln finns bara hos releasebyggaren, aldrig i repot, serverimagen eller agentpaketet. Servern distribuerar paket men etablerar inget förtroende. Det finns ingen osignerad reserv.

Releasebyggaren arbetar på en separat maskin med två nycklar: en releasenyckel för paket och index och en acceptansnyckel för granskad testevidens. Fullständiga kommandon finns i `MIGRATION-ROLLBACK.md`, avsnitt 2.

```bash
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --scope signing      # signeringskontroll
python3 -I scripts/release-gate.py release-packages --pubkey "$RELEASE_PUBKEY" --dockerfile Dockerfile \
  --evidence evidence --evidence-pubkey "$ACCEPTANCE_PUBKEY" --git-commit "$RELEASE_COMMIT"         # releaseacceptans
```

**Signeringskontrollen** visar att releaseuppsättningen är komplett och signerad. Den kontrollerar att varje obligatoriskt paket, launcher och underhållsverktyg finns enligt `packaging/release-contents.json`, att det inte finns dubbletter eller oväntade filer och att hashar, storlekar och versioner stämmer. Den är **ingen releaseacceptans**.

**Releaseacceptansen** kräver dessutom fyra saker:

- digest-pinnade basbilder i förrådets egen, committade `Dockerfile` (en annan Dockerfile eller en ocommittad ändring godtas inte);
- signerad native- och byggevidens med PASS för varje obligatoriskt testfall på varje obligatorisk plattform (`release/acceptance-requirements.json`, evidensschema v2);
- att server-imagen är bunden till commit, Dockerfile, byggkonfiguration, provenance, OCI-manifest och -index, image-ID och CVE-skanning (K-13). Gaten godkänner bara den manifestdigest den skriver ut, aldrig en tagg;
- en ren checkout av exakt den commit som evidensen gäller.

Förtroendemodellen och evidensformatet beskrivs i [docs/RELEASE-ACCEPTANCE.md](docs/RELEASE-ACCEPTANCE.md), och testerna i `ACCEPTANCE-TEST-PLAN.md`. 3.3.0 nekas av gaten i dag (EJ RELEASEGODKÄND).

`release-packages/` innehåller paketen, `RELEASE-INDEX.json` med `.sig`, `RELEASE-STATUS` (`SIGNED`), `RELEASE-TRUST.txt`, `SHA256SUMS` och `INSTALL-SHA256SUMS`. **Publicera `RELEASE-TRUST.txt` genom en kanal som Home-servern inte styr**, till exempel en annan webbplats eller ett signerat meddelande. Bladet innehåller nyckel-ID, publik nyckel och SHA-256 för varje launcher och varje paket.

## Installera en agent (normalt flöde)

1. Logga in i Home över HTTPS. Lägg till hosten i Host inventory.
2. Under Agent status, välj host och Manage token. Skapa en engångskod för rätt kanal (Linux, Windows Update eller WinGet). Koden gäller i fem minuter och kan bara registrera en agent en gång.
3. Klicka på **Copy command** och **jämför launcherns SHA-256 i kommandot med det oberoende publicerade release trust-bladet**. Launchern bär den publika releasenyckeln och verifieraren, så den jämförelsen är det enda förtroendebeslutet. Kör sedan kommandot på hosten:
   - Linux: terminal med sudo eller root (ta bort det inledande sudo om du redan är root). AMD64 och ARM64 väljs automatiskt. Bash, Python 3, curl, coreutils, flock, getent och användarhanteringsverktyg behövs, samt systemd eller Alpine OpenRC.
   - Windows: förhöjd 64-bitars PowerShell på x64 Windows. Lokal exekveringspolicy måste tillåta det verifierade installationsprogrammet. Sänk inte säkerhetskraven. WinGet är en separat valfri systemkanal och behöver en egen kod, WinGet för SYSTEM och lokalt accepterade villkor.
4. Launchern verifierar signaturen och alla filer innan någon paketkod körs. På en ny host visar den nyckel-ID och ber dig skriva det för att etablera den lokala trust store (`/etc/patchplan-home-release-trust`, `C:\Program Files\Patchplan Home Release Trust`). En befintlig trust store ersätts aldrig. Installationsskriptet i paketet verifierar paketet en gång till, oberoende av launchern.
5. Välj lokala rättigheter. Bekräfta utökade rättigheter och skriv engångskoden när installeraren frågar.
6. Kontrollera senaste kontakt, agentversion, Guard-version och rapporterade behörigheter under Agent status.

| Lokalt val | Behörighet |
|---|---|
| Inventory (standard) | Endast inventering |
| Managed | Valda patchar inom lokalt fastställda villkor |
| Full | Managed + massuppdatering + omstart där kanalen stöder detta |

Servern kan inte ändra valet, använda Guard för en åtgärd som lokal policy förbjuder, eller initiera en agentuppgradering. Den visar rapporterade rättigheter; de är inte ett redigerbart serverpolicyfält. Vad Guard garanterar, och inte garanterar, beskrivs i [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

## Befintlig agent

### Värdar med 3.2.3-agent (före 3.3.0)

Kör installationskommandot (efter att ha jämfört launcherns SHA-256). Launchern känner igen den äldre installationen och erbjuder **Migrate** (verifierad uppgradering till 3.2.0, installerar offline-underhållsverktyget och trust store) eller **Uninstall** med det verifierade paketet. Agenten måste vara ledig, och sparade journaler bevaras.

### Värdar med 3.3.0-verktygen

Underhåll sker lokalt och fungerar utan server och utan giltig token. Inget av kommandona hämtar kod som körs utan verifiering mot den lokala trust store.

Linux:

```bash
sudo patchplan-home-maint status
sudo patchplan-home-maint repair                 # återupptar en avbruten installation; återställer först en avbruten uppgradering
sudo patchplan-home-maint upgrade --download     # eller --zip <fil>; bara en nyare, signerad release
sudo patchplan-home-maint rollback               # till den föregående, lokalt verifierade releasen
sudo patchplan-home-maint verify --zip <fil>
sudo patchplan-home-maint uninstall [--full]
sudo patchplan-home-maint hold-status
sudo patchplan-home-maint release-hold <KOD> [--package-state-repaired]
sudo patchplan-home-maint trust show|rotate <rotation.json> <rotation.sig>|add-local --key <base64>
```

Windows (förhöjd 64-bitars PowerShell):

```powershell
$m='C:\Program Files\Patchplan Home Guard\Maint-Windows.ps1'
& $m -Operation Status
& $m -Operation Repair -Channel windows-update
& $m -Operation Upgrade -Download -Channel windows-update        # eller -Zip <fil>
& $m -Operation RecoverUpgrade                                   # efter krasch under uppgradering eller rollback
& $m -Operation Rollback                                         # ett steg tillbaka till den sparade, lokalt verifierade releasen
& $m -Operation Verify -Zip <fil>
& $m -Operation Uninstall -Channel winget [-Full]
& $m -Operation HoldStatus -Channel windows-update
& $m -Operation ReleaseHold -Channel windows-update -HoldCode <KOD> [-PackageStateRepaired]
& $m -Operation TrustRotate -Statement rotation.json -Signature rotation.sig
& $m -Operation TrustAddLocal -Key <base64>
```

En uppgradering är transaktionell: säkerhetskopia, markör, filbyte och verifiering. Avbryts den, till exempel av strömavbrott, blir markören en lokal spärr (`UPGRADE_INCOMPLETE`) tills `repair` (Linux) eller `RecoverUpgrade` (Windows) har återställt eller slutfört den. En kopia av den föregående releasen sparas för `rollback` (Linux) och `-Operation Rollback` (Windows). Rollback går bara ett steg tillbaka, ändrar aldrig lokala rättigheter och går aldrig tillbaka till en release från före 3.3.0.

### Lokala spärrar

Agenten stoppar nya jobb och håller kvar evidensen när utfallet av ett jobb är okänt. Det gäller när journalen är oläsbar, när ett jobb avbröts efter att en paketoperation kan ha startat och när en uppgradering är oavslutad. Spärrkoderna är `OUTCOME_UNKNOWN`, `JOURNAL_QUARANTINED`, `HOLD_UNREADABLE` och `UPGRADE_INCOMPLETE`. Servern visar spärren men kan inte häva den. Kontrollera värden, eventuellt `dpkg --audit` eller motsvarande, och häv spärren lokalt med `release-hold` / `ReleaseHold`. Agenten dödar aldrig en pågående paketoperation och reparerar aldrig dpkg automatiskt. En rapport som kommer in efter att servern stängt jobbet sparas bara som evidens.

## Återinstallation efter avinstallation

Använd det nya installationskommandot och en ny engångskod för rätt kanal. Radera inte Guard eller versionslås manuellt.

- På Windows väljer du först lokala rättigheter för en eventuell ny installation. Efter pakethämtningen visas **RECOVER** eller **CLEAN** om Guard finns kvar utan agent. RECOVER behåller tidigare lokala Guard-rättigheter och tidsfönster. Bekräfta den visade behörigheten. CLEAN använder ditt nya lokala val och ett nytt heldygnsfönster för underhåll. Båda behåller replay-markörer och tidigare Guard-identitet där sådan finns. Om en annan kanal använder äldre Guard måste du först godkänna UPGRADE. Båda kanalerna måste vara lediga. En godkänd uppgradering av gemensam Guard kan kvarstå även om den nya registreringen nekas.
- På Linux väljer du RECOVER eller CLEAN innan du anger behörigheter. Vid RECOVER ska du välja samma profil som tidigare. Manuella alternativ är `bash setup.sh --recover https://home.example.se full` och `bash setup.sh --clean https://home.example.se inventory`. Välj rätt profil och följ bekräftelsen.
- Vid avinstallation betyder REMOVE vanlig avinstallation. FULL flyttar aktiva versionslås till skyddad historik efter sista kanalen. Manuell motsvarighet är `bash setup.sh --full-remove` eller parametern `-FullRemoval` till Uninstall-Runner.ps1. Arkiverad Guard används för integritetskontroll och skydd mot återanvändning vid nästa installation.
- Vid motstridiga rester, skadade filer, oavslutade jobb eller en skyddad Restricted-profil kan lokal granskning krävas. Återställning efter strömavbrott under filbyte är inte garanterad. Kontrollera alltid senaste kontakt och rapporterade rättigheter efteråt.
- På Linux kan `bash setup.sh --recover|--clean <server> <profil>`, `--resume`, `--upgrade`, `--uninstall` och `--full-remove` fortfarande köras från ett uppackat, verifierat paket. `setup.sh` verifierar paketet först och avbryter om signaturen inte stämmer.

## Manuell installation och felsökning

Agent status → Install agent → Manual verified ZIP downloads. Verifiera paketet innan uppackning, antingen med `patchplan-home-maint verify --zip <fil>` på en värd som redan har trust store, eller med launchern (`--verify-zip`). Jämför också med paketets SHA-256 i release trust-bladet.

Linux, som root (byt filnamn till rätt arkitektur):

```bash
install -d -m 700 /root/patchplan-home-3.2.0
unzip /root/patchplan-home-3.2.0-linux-amd64.zip -d /root/patchplan-home-3.2.0
cd /root/patchplan-home-3.2.0
PATCHPLAN_HOME_TRUST_KEY=<publik nyckel från trust-bladet> bash setup.sh https://home.example.se inventory
systemctl status patchplan-home-agent-go.timer --no-pager
```

`PATCHPLAN_HOME_TRUST_KEY` behövs bara på en värd utan trust store. På OpenRC kontrolleras tjänsten med `rc-service patchplan-home-agent-go status`.

Windows (privat administratörskatalog, förhöjd 64-bitars PowerShell):

```powershell
.\Setup.ps1 -Server https://home.example.se -Channel windows-update -Access Inventory -TrustKey <publik nyckel>
.\Setup.ps1 -Server https://home.example.se -Channel winget -Access Inventory -AcceptWinGetAgreements
```

## Säkerhetsmodell

En komprometterad server, adminsession eller agenttoken kan inte höja lokal policy, byta betrodd releasenyckel, köra godtycklig kod eller avinstallera agenten på distans. Lokal root/SYSTEM ligger utanför skyddsgränsen. Detaljer, Guards garantier och exakta kommandon per pakethanterare finns i [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).

Webbgränssnittet har en CSP utan inline-skript (`default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'self'`). All agentrapporterad text escapas innan den visas.

## Verifiering

Kör från källträdet (se `IMPLEMENTATION_STATUS.md` för senaste resultat och `TEST-MATRIX.md` i leveransen):

```bash
npm ci --ignore-scripts
PATCHPLAN_TIMEZONE=Europe/Stockholm node --test scripts/*.test.mjs
(cd guard && go test ./...) && (cd tools/release-sign && go test ./...) && (cd agents/windows/go && go test ./...) && (cd agents/go && go test ./...)
for t in release-verify release-gate home-build home-online home-enrollment local-guard-policy reproducible-build ci-migration ci-workflow windows-task-policy docker-build-sim; do python3 -I scripts/$t.test.py; done
python3 -I scripts/check-shared-sources.py
python3 -I scripts/check-ps-structure.py agents/windows/*.ps1 packaging/*.ps1 scripts/*.ps1
unshare -Ur python3 -I scripts/home-setup-isolated.test.py
unshare -Ur python3 -I scripts/ci-migration-test.py --baseline patchplan-home-3.2.3.zip --result migration-result.json   # 3.2.3-migreringen; PASS bara med den pinnade baseline
```

Native-tester på Windows och riktiga Linux-distributioner, PowerShell, Docker-bygget, CI och registry-uppslag av basbildsdigests har inte körts i 3.3.0-arbetsmiljön. De är markerade BLOCKED. Chroot, mockar, statisk analys och korskompilering räknas inte som native-tester.

AGPL-3.0 och medföljande tredjepartslicenser gäller.

## Äldre versionsanteckningar (3.1.x–3.2.x)

Avsnitten nedan beskriver beteende hos äldre agenter som fortfarande kan vara installerade före migrering.

### Windows TLS i 3.1.7

Kopiera ett nytt kommando efter serverbygget. De två GET-anropen för installationen stänger av KeepAlive och tillåter även nya försök vid ReceiveFailure, ConnectionClosed och KeepAliveFailure utan HTTP-svar i Windows PowerShell. Detta gäller inte POST-anrop. Testa i ett nytt förhöjt PowerShell-fönster utan manuellt TLS-val. En redan registrerad Windows-agent behöver Upgrade för att få den nya transportkoden. Välj inte nyregistrering för en fungerande host.

Vid nyregistrering används .NET med KeepAlive avstängt. Nedladdningen börjar med SystemDefault. Den TLS-inställning som lyckades vid verifierad pakethämtning används direkt vid registrering. Lyckad registrering sparar inställningen lokalt för poll och rapportering. Ett uttryckligt val som Tls13 kräver fortsatt stöd från proxyn. Upgrade ändrar inte befintlig lokal TLS-konfiguration. Repair erbjuder uttryckligt lokalt val av den TLS-policy som fungerade vid nedladdningen; manuellt kan du välja `-Resume -TlsPolicy Tls13`. För manuell nyinstallation kan du ange `-TlsPolicy Tls13` till Setup.ps1.

Vid PPH_ENROLL_UNCONFIRMED kan servern ha tagit emot koden. Kontrollera registreringen och skapa en ny kod för rätt kanal innan du försöker igen. Behåll Guard.

Vid identifierade förhandlingsfel prövas TLS 1.3 och sedan TLS 1.2 där de stöds. Uttryckliga lokala val av Tls12 eller Tls13 respekteras. Certifikatkontroll är aktiv under varje försök. HTTP-fel, nekad registrering, timeout och identifierade förtroendefel leder inte till nya TLS-försök. Windows PowerShell återställer processens tidigare inställning i finally. PowerShell 7 använder anropsspecifika inställningar.

Konsolen visar lyckad TLS-inställning för nedladdning och registrering. Kontrollera fältet tlsPolicy i api-success i agentens runner.log. SystemDefault beskriver inställningen och avslöjar inte den förhandlade protokollversionen. PPH_TLS_001 betyder att inget tillgängligt försök lyckades. Granska då Schannel, certifikatkedja och proxy.

Det lokala testet `./scripts/home-tls.test.ps1` simulerar fel utan nätanslutning och testar ordningsföljd, återställning och explicita val. PowerShell-testet har inte körts i utvecklingsmiljön.

### Guard på Windows i 3.1.7

Efter serverbygget, kopiera det nya kommandot för en redan installerad kanal. Kör i förhöjd 64-bitars PowerShell och välj Upgrade när båda kanalerna är lediga. Båda använder samma Guard och uppgraderas tillsammans. Kontrollera agentversion 3.1.10 i Agent status före nästa jobb.

Agenten skickar enbart jobb-ID, åtgärd, tidsgräns, paket, undantag och den lokala profilen som UTF-8 utan BOM. Ett saknat undantagsfält ger en tom lista. Ett saknat paketfält för ett patchjobb nekas. Agenten upprepar inte Guard-anropet vid fel.

I runner.log visar guard-decision vilken kontroll som kördes och dess exitCode. Kod 20 avser ogiltig JSON eller datatyp, 21 ogiltiga jobbfält, 22 otillåtet paketnamn och 23 fel vid läsning av indata. Lokala skrivfel och timeout ger guard-transport-failed. Behåll lokal policy och replay-skydd vid felsökning.

Från uppackad källkod på en testhost med Managed eller Full för Windows Update kan du köra `./scripts/home-guard.test.ps1 -InstalledGuard`. Testet använder en utgången tidsgräns och förväntar sig kod 13. Utan växeln testas enbart serialiseringen. Windows- och Go-testerna är förberedda men inte körda här. Den tidigare nekade KB-installationen behöver verifieras i Windows.

### Lokal Windows-avinstallation utan serverkontakt (3.1.7 eller senare)

Kör i förhöjd 64-bitars PowerShell. Vänta tills agenten är ledig. Installerarens lokalt pinnade avinstallerare verifierar sina filer mot buildens manifest och behöver ingen token eller HTTPS-anslutning:

```powershell
& 'C:\Program Files\Patchplan Home Guard\Uninstall-Runner.ps1' -Channel windows-update
& 'C:\Program Files\Patchplan Home Guard\Uninstall-Runner.ps1' -Channel winget -WinGetSystem
```

Lägg till `-FullRemoval` på den sista kanalen för att flytta Guard till skyddad historik. Oavslutade jobb blockerar avinstallation: radera inte journaler. Återkalla den gamla token eller bekräfta borttagningen i GUI efteråt. Hämta en ny kod vid återinstallation. Den lokala avinstalleraren tillkommer vid nyinstallation eller lyckad uppgradering till 3.1.7. För äldre versioner används den verifierade manuella ZIP-filen.

Windows Home stöder x64, Windows Update och valfri WinGet under SYSTEM. Windows med annan Program Files-sökväg än `C:\Program Files` nekas uttryckligt. Validering, felsökning och kvarvarande Windows-testfall beskrivs i [WINDOWS-VALIDATION.md](WINDOWS-VALIDATION.md).

### Windows 3.1.10 – uppgradering med sparat jobb

Välj Upgrade när båda kanalerna är lediga. Låt journalfilerna ligga kvar. Uppgraderingen kontrollerar uppgifter, lås och journaler per kanal. Efter verifierat filbyte försöker den skicka ett redan sparat resultat över HTTPS. PPH_RESULT_CONFIRMED betyder att servern kvitterat resultatet. PPH_RESULT_STALE betyder att servern redan avslutat jobbet med ett annat resultat. Båda bevarar journalen som reported-<jobb-id>.json i den skyddade agentkatalogen tills kanalen avinstalleras. PPH_REPORT_DEFERRED lämnar journalen för återförsök vid nästa schemalagda körning. Kontrollera serverkontakt och runner.log om detta fortsätter.

Avbruten executing återrapporteras som okänd vid nästa agentkörning. Kontrollera inventeringen innan du beställer ett nytt jobb. Vid reboot kontrolleras tidigare omstart. Ingen ny omstart begärs vid återställning. En pågående körning, låst kanal, oklar reservation (claiming), motstridiga journaler eller underkänd journalvalidering blockerar fortfarande uppgraderingen. En tidigare inaktiverad uppgift behöver lokal Repair för att återupptas. Avinstallation kräver fortsatt att aktiva journaler hanterats.

### Linux 3.1.9 – uppgradering med sparat jobb

Kör installationskommandot på hosten och välj Upgrade. Uppgraderingen kontrollerar att agenten är ledig och tar agentens exklusiva lås. Både Upgrade och Resume kontrollerar journalens ägare, rättigheter, jobb-ID, kanal och fas. Uppgraderingen bevarar pending.json utan att utföra jobbet. När den uppgraderade agenten startar hanterar den journalen före nya jobb.

- result skickas igen tills servern kvitterar. Därefter ersätter journalen last-result.json i den privata tillståndskatalogen. Endast senaste resultatet sparas där.
- executing rapporteras som okänt. Kontrollera ny inventering innan du beställer fler åtgärder.
- reboot kontrolleras mot boot-ID utan att begära en ny omstart. Efter tio minuter utan bekräftelse rapporteras okänt resultat.
- En aktiv körning, olöst reservation (claiming), väntande migrering eller underkänd journal stoppar uppgraderingen. Kontrollera agentloggen och bevara journalen. Avinstallation blockeras fortfarande av väntande jobb.

Linux-återrapportering sker vid nästa agentkörning. Vid utebliven serverkontakt ligger resultatet kvar. Kontrollera senast rapporterade version och jobbstatus i Agent status efter återanslutning.
