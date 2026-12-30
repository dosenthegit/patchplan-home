# Köra pakethanterarproven

Kräver Docker och nät till Ubuntus arkiv och GitHub. Inget här ingår i `source/`, och inget körs på en riktig host.

1. Bygg `pph-rpm` av `Dockerfile` (dnf 4.14, zypper 1.14.68, rpm 4.18.2 på Ubuntu 24.04).
2. Bygg `pph-dnf5:ok` av `Dockerfile.dnf5` med källkoden för librepo 1.17.0 (`l.tgz`) och dnf5 5.1.17 (`d.tgz`) från GitHub. Länkningen av dnf5 behöver `-DCMAKE_EXE_LINKER_FLAGS="-Wl,--no-as-needed -lgpgme"`.
3. Importera `pph-alpine:3.22` och `pph-alpine:3.23` från `alpinelinux/docker-alpine` på GitHub.
4. Lägg de två `real_*_test.go` i `agents/go/` i en kopia av källkoden. `all348.sh KÄLLA` kör senaste, `all3.sh KÄLLA` kör exakt. Varje pakethanterare får en ny container. Sökvägarna i skripten är de som användes här.
