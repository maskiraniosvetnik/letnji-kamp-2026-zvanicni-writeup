# Letnji kamp — OSINT (SecureClick)

**HUB201 Letnji sajber kamp**  
Zvanični writeup · OSINT modul (meta: `https://secureclick.rs/`).

> Zadaci se rešavaju isključivo pasivnim OSINT metodama. Za zadatke 1308–1313 opisan je metod, bez provere svakog koraka.

---

## 1306 · Javna IP adresa

**Zadatak.** Koristeći **neinvazivne** metod otkrij IP adresu web sajta ``` Unesi nađenu IP adresu u polje za flag. ```

### Rešenje

Pasivno razrešavanje DNS-a daje A zapis domena:
```
dig +short secureclick.rs A      # 163.172.126.9
```
**Odgovor:** `163.172.126.9`

---

## 1307 · ASN hosting infrastrukture

**Zadatak.** Pronađi ASN broj hosting infrastrukture web sajta. *Primer flag-a:* ``SXH{AS12345}``

### Rešenje

IP se mapira na ASN (autonomni sistem hostinga) preko Team Cymru/whois:
```
whois -h whois.cymru.com " -v 163.172.126.9"
# AS12876 - Scaleway SAS, FR
```
**Flag:** `SXH{AS12876}`

---

## 1314 · Šest relevantnih poddomena

**Zadatak.** Otkirj svih 6 poddomena i poređati ih po abecednom redu *Format flag-a* `SXH{poddomenA_poddomenB_poddomenC_poddomenD_poddomenE_poddomenF}`

### Rešenje

Enumeracija poddomena (DNS/CT logovi; svi se razrešavaju na 163.172.126.9). Šest relevantnih, abecedno: `archive, lab, mirror, preview, relay, status`.
```
for s in archive lab mirror preview relay status; do dig +short $s.secureclick.rs A; done
```
**Flag:** `SXH{archive_lab_mirror_preview_relay_status}`

---

## 1308 · Skriveni PDF

**Zadatak.** Pronađi skriveni PDF fajl na web sajtu. *Format flag-a* `SXH{naziv_fajla}` *Naziv fajla unesi bez ekstenzije*

### Rešenje

Skriveni PDF se nalazi pasivnim pregledom sajta/arhive (npr. `robots.txt`, listanje `archive` poddomena, ili indeksirani linkovi). Naziv fajla (bez ekstenzije) je traženi flag: `integration-guidelines-rev2`.

**Flag:** `SXH{integration-guidelines-rev2}`

---

## 1309 · Pseudonim

**Zadatak.** Otkrij ko je autor PDF fajla iz prethodnog zadatka. *Format flag-a* `SXH{naziv_autora}`

### Rešenje

Autor PDF-a iz 1308 čita se iz metapodataka dokumenta:
```
exiftool integration-guidelines-rev2.pdf | grep -i author
# Author: n0cturne_17
```

**Flag:** `SXH{n0cturne_17}`

---

## 1310 · integrity seed, decimal release i maintainer_ref

**Zadatak.** Pronađi integrity seed decimal release i maintainter_ref. ``` Čuo sam da poddomeni mogu da sakriju mnogo toga! ``` **Flag format:** `SXH{integrity-seed_decimal-release_maintainer-ref}`

### Rešenje

Tri vrednosti (integrity seed, decimal release, maintainer_ref) kriju se po poddomenima/zapisima (hint: „poddomeni mogu da sakriju mnogo toga" — npr. TXT/health/status endpointi). Spojene daju flag.

**Flag:** `SXH{e7c1_47_ops7c}`

---

## 1311 · Pronađi GIT

**Zadatak.** Pronađi naziv povezane git organizacije i repozitorijuma. ``` Poddomeni... Endpointi... Juče ne bih znao da ti kažem šta je to... ``` **Flag format:** SXH{organizacija_repozitorijum}

### Rešenje

Sa poddomena/endpointa (npr. `archive`/`mirror`) vodi trag do povezane GitHub organizacije i repozitorijuma: organizacija `sc-archive-47`, repo `legacy-bridge`.

**Flag:** `SXH{sc-archive-47_legacy-bridge}`

---

## 1312 · Pronađi uljeza

**Zadatak.** Nadji i zabeleži lažni trag ostavljen na sajtu. *Format flag-a* `SXH{Ime_ciklus_izdanje}`

### Rešenje

Na sajtu je namerno ostavljen **lažni trag** (kontrolisani mamac) koji vodi na pogrešnu osobu — treba ga prepoznati i odbaciti: `Bogdan_SC24-Q2_46`.

**Flag:** `SXH{Bogdan_SC24-Q2_46}`

---

## 1313 · Pravi identitet vlasnika

**Zadatak.** Pronađi pravi identitet vlasnika *Format flag-a* `SXH{ime_prezime}`

### Rešenje

Povezivanjem tragova (dokumenti, mrežni servisi, git, blockchain transakcija) i odbacivanjem lažnog traga iz 1312, pravi održavalac infrastrukture je **Lazar Brkić**.

**Flag:** `SXH{Lazar_Brkic}`
