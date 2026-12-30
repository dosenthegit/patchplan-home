# Plattformsstöd

| | Senaste tillåtna | Exakt | Alla | Omförsök, namngivna | Omförsök, alla |
|---|---|---|---|---|---|
| **APT** (Debian, Ubuntu) | Ja | Ja | Ja | Ja | Ja |
| **DNF 4 och 5** (Fedora, RHEL, Rocky) | Ja | Ja | Ja | Nej | Ja |
| **Zypper** (openSUSE) | Ja | Ja | Ja | Ja | Ja |
| **APK** (Alpine) | Ja | **Nekas** | Ja | Nej | Ja |
| **Windows Update** | Ja, samma UpdateID | Ja, även revision | Ja | Ja | Ja |
| **WinGet** | Ja | Ja, kräver `-Version` i modulen | Ja | Nej | Ja |
| **Agent före 3.4.1** | **Nekas** | Som förut | Som förut | Nej | Nej |

## Vad som är provat här

| | Provat med | Inte provat |
|---|---|---|
| **APT** | Riktig agent, server, Guard och apt på Ubuntu 24.04 i container med systemd | Debian 12, arm64. Körs av `ci` |
| **DNF 4.14.0, DNF 5.1.17, Zypper 1.14.68** | Agentens kod mot de riktiga programmen, på Ubuntu | Fedora, Rocky, RHEL och openSUSE som system, SELinux, signerade arkiv |
| **APK 2.14 och 3.0** | Agentens kod i Alpine 3.22 och 3.23, signerat labbarkiv | OpenRC, agenten som tjänst, Guard på Alpine |
| **Windows** | Arbetaren i PowerShell 7 på Linux med simulerad WUA och WinGet, Go-programmen under Wine | **Allt på riktig Windows** |

## Kända begränsningar

1. **DNF 4** kan utföra en del av ett jobb. Det visas som `PARTIAL_RESULT`.
2. **APK:** skulle uppdateringen även ta bort eller nedgradera ett paket nekas jobbet med `PLAN_NOT_ALLOWED`.
3. **Byter hosten spegel eller arkivadress medan ett jobb väntar** nekas det. Beställ igen. Nästa körning av ett schema påverkas inte.
4. **WinGet:** att lokala pins respekteras är inte bekräftat på riktig Windows.
5. **Piloter för alla uppdateringar:** ändras fler än cirka 500 paket på en gång godkänns piloten aldrig automatiskt.
6. **Beroenden** väljs av pakethanteraren och ingår inte i beställningen. De redovisas som andra ändrade paket.
7. **CVE-skanning** av imagen är inte körd här. Den ingår i `ci`.
