# Från leverans till release

**1. Kontrollera och hämta grenen** (i den uppackade mappen):

```bash
sha256sum -c --quiet SHA256SUMS && echo OK
BUNDLE="$PWD/git/release-3.4.1-latest.bundle"
git clone https://github.com/dosenthegit/patchplan-home.git patchplan-341 && cd patchplan-341
git fetch "$BUNDLE" release/3.4.1-latest:release/3.4.1-latest
git rev-parse release/3.4.1-latest release/3.4.1-latest^{tree}
```

Svaret ska vara `b55b5e7197b2131233bb5ec4b449226b68d0128e` och `424108e86f0423b91bec994f4fa2d978324a0efe`. Bundlen innehåller alla 38 commits efter `ab0c17f`, så de tidigare grenarna behövs inte.

**2. Pull request:** `git push origin release/3.4.1-latest`. Vänta på grön `rapid-readiness`, granska de skyddade filerna i `logs/risk-plan.txt` och slå samman med *Create a merge commit*. Trädet på `main` ska vara detsamma som ovan.

**3. Kör *Actions → ci → Run workflow* på `main`.** Notera länk, försök och commit. Slå inte samman något annat under tiden.

**4. Kör `BLOCKERS.md`.** Punkt 1 där är snabb och läser bara. Gör den först.

**5. Först därefter,** om allt är godkänt: sätt `PATCHPLAN_POLICY_REVISION` till den granskade commiten på `main` i båda miljöerna. Följ sedan `docs/PRODUCTION-RELEASE.md` och stanna före `production-publish` tills alla fall är PASS.
