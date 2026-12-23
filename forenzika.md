# Letnji kamp — Digitalna forenzika

**HUB201 Letnji sajber kamp**  
Zvanični writeup · izazovi 1005–1012 (metapodaci, steganografija, arhive, logovi, obrisani fajlovi).

---

## 1005 · Skriveno jezero

**Zadatak.** Preuzmi priloženi fajl i otkrij ime ovog tajnog jezera. ``HEJ! Poznato mi je ovo jezero od nekud!``

### Rešenje

Fajl je JPEG; lokacija se krije u EXIF GPS metapodacima.
```
exiftool -n -GPSLatitude -GPSLongitude jezero.jpg
# 46.0978, 19.7549
```
Koordinate (46.0978 N, 19.7549 E) vode na jezero kod Subotice. To je **Palićko jezero**.

**Odgovor:** `Palićko jezero`

---

## 1006 · Napušteni objekat

**Zadatak.** Preuzmi priloženi fajl i pronađi tragove koji su u njemu sakriveni. ``Drug mi je poslao ovu sliku, rekao je da je najmanje bitno to gde se nalaziš već šta nosiš sa sobom...``

### Rešenje

PNG, hint „nije bitno gde si nego šta nosiš" → poruka je u **LSB** (najmanje značajnim bitovima) piksela. `zsteg` čita LSB kanale:
```
zsteg -a Napusteni_objekat.png
# b1,rgb,lsb,xy  text: "SXH{najmanje_bitno?}"
```

**Flag:** `SXH{najmanje_bitno?}`

---

## 1007 · Tajna vode

**Zadatak.** Preuzmi priloženi fajl i pronađi tragove koji su u njemu sakriveni. ``Alge su prekrile vodu... u toj vodi može svašta da leži... Pitam se da li tako nešto može da se uradi i sa fajlovima?``

### Rešenje

JPEG ima „zalepljen" ZIP na kraju (posle kraja slike). `binwalk` ga vidi, pa se raspakuje:
```
binwalk voda.jpeg          # ZIP archive na offsetu 0x123EF
binwalk -e voda.jpeg       # ili: unzip voda.jpeg
cat flag.txt               # SXH{privezan_z1p}
```

**Flag:** `SXH{privezan_z1p}`

---

## 1008 · Zapisnik sa sastanka

**Zadatak.** Preuzmi priloženi fajl i pronađi tragove koji su u njemu sakriveni. ``Mislim da su sve informacije već dostupne u tekstu sa sastanka.``

### Rešenje

Tekst sa sastanka (`sastanak.txt`) odaje lozinku arhive: „lozinku… svi su se složili: **vladar123**". Njome se otključava `backup.zip`:
```
unzip -P vladar123 backup.zip
cat flag.txt               # SXH{arhiva_otkljucana}
```

**Flag:** `SXH{arhiva_otkljucana}`

---

## 1009 · Uputstvo

**Zadatak.** Preuzmi priloženi fajl i pronađi flag. ``Jednom sam čuo da je word docx po nečemu sličan java .jar fajlu? Možda i grešim...``

### Rešenje

DOCX je ZIP (otud hint „slično .jar fajlu"). Flag je u metapodacima dokumenta — polje `dc:creator` u `docProps/core.xml`:
```
unzip -p upustvo.docx docProps/core.xml
# <dc:creator>SXH{mudar_kreator}</dc:creator>
```

**Flag:** `SXH{mudar_kreator}`

---

## 1010 · Šifrovana poruka

**Zadatak.** Preuzmi priloženi fajl i pronađi flag. ``Moje privatne beleške... Strogo poverljivo!``

### Rešenje

U belešci je „Šifrovana poruka" — heksadecimalna niska. Dekodiranje heksa daje ASCII:
```
echo 5358487b6865785f6d61737465727d | xxd -r -p
# SXH{hex_master}
```

**Flag:** `SXH{hex_master}`

---

## 1011 · Analiza logova

**Zadatak.** Preuzmi priloženi fajl i otkrij koja IP adresa je uspešno izvršila brute-force napad i u koje vreme se desio neovlašćeni ulaz. **Primer formata flag-a:** ```SXH{192.168.0.0_11:07:12}```

### Rešenje

U pristupnom logu jedna adresa ponavlja `POST /api/login` sa odgovorom `401` (neuspeh), pa jednom dobije `200` (uspeh) — klasičan brute-force:
```
grep '/api/login' auth_logs.log | grep -E ' 401| 200'
# 203.0.113.45 ... 401 (više puta) ... [2024-01-15 13:05:47] POST /api/login HTTP 200
```
Napadač: `203.0.113.45`; vreme neovlašćenog ulaza (prvi 200): `13:05:47`.

**Flag:** `SXH{203.0.113.45_13:05:47}`

---

## 1012 · Obrisani disk

**Zadatak.** Preuzmi priloženi fajl i pronađi flag. ``Negde na ovom disku sam imao sačuvan flag u .txt formatu... Mislim da sam ga obrisao...``

### Rešenje

Disk image sadrži obrisan `.txt`. The Sleuth Kit izlista i obrisane fajlove (* označava obrisan), pa se sadržaj izvuče po inode-u:
```
fls -r -d obrisani-disk.img          # * ... flag.txt (obrisan)  -> inode N
icat obrisani-disk.img N             # SXH{prav1_detekt1v}
```
(Alternativa: `foremost` / `photorec` za carving obrisanih fajlova.)

**Flag:** `SXH{prav1_detekt1v}`
