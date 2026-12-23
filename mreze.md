# Letnji kamp — Mrežna forenzika

**HUB201 Letnji sajber kamp**  
Zvanični writeup · izazovi 1105–1111 (analiza .pcap snimaka: DNS/FTP/HTTP/ICMP).

---

## 1105 · DNS egzfiltracija

**Zadatak.** Preuzmi priloženi fajl i pronađi tragove koji su u njemu sakriveni. ``Znaš li šta su poddomeni? Ja znam! Zato sam tamo i šifrovao flag!``

### Rešenje

Napadač je flag iznosio kroz **DNS poddomene**. Hekse iz labela se nadovežu i dekoduju:
```
tshark -r dns_egzfiltr.pcap -Y 'dns.flags.response==0' -T fields -e dns.qry.name
# 5358487b.exfil...  646e735f...  65677a66...  696c7472...  7d...
echo 5358487b646e735f65677a66696c74727d | xxd -r -p
# SXH{dns_egzfiltr}
```

**Flag:** `SXH{dns_egzfiltr}`

---

## 1106 · FTP brute force

**Zadatak.** Preuzmi priloženi fajl i otkrij vreme početka i kraja brute-force napada. ``Napadač je nešto ukrao a ne znam šta! Ma, ako sam zaboravio, sigurno nije ni važno...``

### Rešenje

Niz `PASS` pokušaja sa odgovorom `530` (pogrešna lozinka), pa `230` (uspeh) = brute-force. Napad traje od **23:46:40** do uspeha u **23:46:44**; odmah zatim napadač povlači fajl `nota.txt` koji nosi flag:
```
tshark -r ftp_bruteforce.pcap -Y ftp -T fields -e frame.time -e ftp.request.command -e ftp.response.code
# ... PASS/530 (više puta) ... 230 "logged in" ... RETR nota.txt
strings ftp_bruteforce.pcap | grep SXH   # SXH{brutalna_sila}
```

**Flag:** `SXH{brutalna_sila}`

---

## 1107 · FTP kredencijali

**Zadatak.** Preuzmi priloženi fajl i otkrij flag. ``Koristićemo FTP! Ljudi kažu da nije bezbedan ali šta je najgore što može da se desi?``

### Rešenje

FTP šalje kredencijale u čistom tekstu (`USER`/`PASS`), pa se vide direktno u saobraćaju; flag je u preuzetom sadržaju:
```
tshark -r ftp_kredencijali.pcap -Y 'ftp.request.command=="USER"||ftp.request.command=="PASS"' -T fields -e ftp.request.arg
# USER ana / PASS sifra123
strings ftp_kredencijali.pcap | grep SXH   # SXH{ftp_nije_siguran}
```

**Flag:** `SXH{ftp_nije_siguran}`

---

## 1108 · HTTP kontejner

**Zadatak.** Preuzmi priloženi fajl i pronađi flag. ``Header... Footer... Ovo je isto kao word!``

### Rešenje

Flag nije u telu odgovora nego u **HTTP zaglavlju** (otud „Header… isto kao Word" — gde se krije metapodatak). Zaglavlje `X-Admin-Token` je base64:
```
tshark -r http_kontejner.pcap -O http | grep -i x-admin-token
# X-Admin-Token: U1hIe2hlYWRlcl9zZWtyZXR9
echo U1hIe2hlYWRlcl9zZWtyZXR9 | base64 -d   # SXH{header_sekret}
```

**Flag:** `SXH{header_sekret}`

---

## 1109 · HTTP preuzimanje

**Zadatak.** Preuzmi priloženi fajl i pronađi flag. ``Preuzeo sam nešto! Neću da ti kažem šta ali daću ti network capture :) ``

### Rešenje

Kroz HTTP je preuzeta slika; izvuče se iz snimka pa pročita:
```
tshark -r http_preuzimanje.pcap --export-objects http,./out
strings out/logo.png | grep SXH            # SXH{slika_tekst}
```

**Flag:** `SXH{slika_tekst}`

---

## 1110 · ICMP tunel

**Zadatak.** Preuzmi priloženi fajl i otkrij flag. ``Ako iscepkam papir na parčiće i spakujem u tri kutije... Da li bi i dalje mogao da pročitaš poruku ako ti dam sve kutije?``

### Rešenje

Flag je iscepkan u **tri ICMP paketa** (hint „tri kutije"). Svaki nosi marker `deadbeef0001` pa parče heksa; spajanjem i dekodiranjem:
```
tshark -r icmp_tunel.pcap -Y icmp -T fields -e data.data
# ...5358487b6963...  ...6d705f7475...  ...6e656c7d...
echo 5358487b69636d705f74756e656c7d | xxd -r -p   # SXH{icmp_tunel}
```

**Flag:** `SXH{icmp_tunel}`

---

## 1111 · Proveri me

**Zadatak.** Preuzmi priloženi fajl i pronađi flag. ``Vidim da sve možeš da rešiš, ali ovo NIKO još nije video!`` ``` "Nema ničeg varljivijeg od očigledne činjenice." - Sherlock Holmes ```

### Rešenje

Hint („najvarljivija je očigledna činjenica") navodi na sumnju, ali poenta je suprotna: podatak je **svuda u čistom tekstu** (HTTP telo, UDP payload), dok su ICMP `ping` i `01020304` samo mamci:
```
strings proveri_me.pcap | grep SXH
# CHUNK1=SXH{plaintext_security}
```
Isti string je i u HTTP odgovoru `/admin` i u UDP payload-u — plaintext nije tajna.

**Flag:** `SXH{plaintext_security}`
