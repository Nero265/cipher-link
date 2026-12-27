# CipherLink protokol (verzija 1)

Ovaj dokument opisuje šta dve aplikacije moraju isto da rade da bi razmenjivale poruke i fajlove, bez obzira na tehnologiju.

Algoritmi (kombinacija 7): **A5/1**, **XTEA u OFB modu**, **BLAKE**.

**Status:**
- ✅ **Utvrđeno**: već postoji u kodu.
- 🟡 **Predlog**: treba da se dogovorimo pre testiranja.

## 1. Konekcija 🟡

- Jedan TCP socket. Jedna strana sluša, druga se povezuje. Podrazumevani port je `5000` i može da se promeni.
- Obe strane šalju i primaju u bilo kom trenutku.
- Frejmovi se šalju celi, jedan za drugim, bez mešanja delova dva frejma.

## 2. Frejm ✅

| Redosled | Polje | Veličina | Vrednost |
|---|---|---|---|
| 1 | magic | 4 B | ASCII `CLNK` (`43 4C 4E 4B`) |
| 2 | verzija | 1 B | `01` |
| 3 | dužina headera | 4 B | uint32, **big-endian**, od 1 do 65536 |
| 4 | header | N B | JSON, UTF-8 bez BOM-a |
| 5 | payload | `encryptedSize` B | šifrovani sadržaj |
| 6 | dužina heša | 1 B | od 1 do 64 |
| 7 | heš | toliko B | sirovi bajtovi |

TCP ne čuva granice poruka, pa svako polje čitajte u petlji dok ne dobijete tačan broj bajtova.

## 3. Header

### Polja ✅

| Polje | JSON tip | Obavezno | Opis |
|---|---|---|---|
| `type` | string | da | vrsta poruke (tabela ispod) |
| `sender` | string | da | ime pošiljaoca |
| `timestamp` | string | da | ISO 8601 sa zonom, npr. `2026-12-22T14:05:00+01:00`; delovi sekunde su opcioni i primalac prihvata oba oblika |
| `encryptedSize` | broj | da | dužina payload-a u bajtovima |
| `algorithm` | string | za `text` i `file` | primenjeni algoritam |
| `fileName` | string | za `file` | originalni naziv sa ekstenzijom |
| `iv` | string | za `text` i `file` | Base64 |
| `hashAlgorithm` | string | za `text`, `file` i `keyExchange` | naziv heš funkcije; ako ga nema, podrazumeva se `BLAKE-256` |

- Nazivi polja su camelCase i razlikuju se velika i mala slova.
- Polja bez vrednosti se izostavljaju.
- Nepoznata polja primalac ignoriše.
- Koristite JSON biblioteku: specijalni znakovi, ćirilica i `+` (u `timestamp` i `iv`) mogu stići kao `\uXXXX` (npr. `\u002B`).

### Vrednosti za `type` ✅ (nazivi), 🟡 (sadržaj)

| `type` | Payload |
|---|---|
| `hello` | prazan |
| `keyExchange` | javni DH ključ |
| `text` | šifrovan UTF-8 tekst |
| `file` | šifrovan sadržaj fajla |
| `fswStart` | prazan |
| `fswStop` | prazan |
| `error` | opis greške, nešifrovan UTF-8 |

### Vrednosti za `algorithm` i `hashAlgorithm` 🟡

`"A5/1"`, `"XTEA-OFB"` i `"BLAKE-256"`.

### Primer

```json
{
  "type": "file",
  "sender": "Nenad",
  "timestamp": "2026-12-22T14:05:00+01:00",
  "encryptedSize": 1234,
  "algorithm": "XTEA-OFB",
  "fileName": "slika.png",
  "iv": "AAECAwQFBgc=",
  "hashAlgorithm": "BLAKE-256"
}
```

## 4. Heš i integritet 🟡

- Heš je **BLAKE-256** (32 bajta). To je originalni BLAKE, **ne** BLAKE2 ni BLAKE3.
- Računa se nad **payload-om onako kako putuje** (šifrovanim). Header ne ulazi u heš.
- Svaki frejm ima heš. Za prazan payload to je heš praznog niza.
- Primalac prvo proverava heš, pa tek onda dešifruje. Ako se heš ne slaže, odbacuje sadržaj i ne čuva fajl.

## 5. Razmena ključa (Diffie-Hellman) 🟡

DH je izabran za našu aplikaciju. Parametri su predlog:

- Grupa: **2048-bitna MODP grupa 14 iz RFC 3526**, `g = 2`.
- Redosled: obe strane pošalju `hello`, pa obe pošalju `keyExchange`.
- Payload za `keyExchange`: javni ključ kao tačno **256 bajtova, big-endian** (dopunjen nulama sleva).
- Zajednička tajna `S` se zapisuje isto tako, na 256 bajtova.
- `K = BLAKE-256(S)`
- Ključ za XTEA su prvih **16 bajtova** od `K`, a za A5/1 **8 bajtova od 17. do 24.** (`K[16..23]`), da se ključevi ne preklapaju.
- Novi ključ za svaku konekciju. Isti ključ važi za oba smera.

Ovaj DH nema proveru identiteta, pa ne štiti od man-in-the-middle napada.

## 6. Algoritmi

Sva tri algoritma ne menjaju dužinu sadržaja niti koriste padding: `encryptedSize` je jednak dužini originala. Prazna poruka ima `encryptedSize = 0`.

Pošiljalac pravi novi nasumičan `iv` za **svaku** poruku i fajl.

### A5/1

✅ Generator ključnog niza, po referentnoj implementaciji Briceno/Goldberg/Wagner:
- Bitovi ključa i broja frejma ubacuju se od najnižeg (LSB prvi), zatim sledi 100 taktova mešanja.
- Izlazni bitovi se pakuju u bajtove od najvišeg (MSB prvi).

Test vektor:
- ključ: `12 23 45 67 89 AB CD EF`
- broj frejma: `0x134`
- prvih 114 bitova: `53 4E AA 58 2F E8 15 1A B6 E1 85 5A 72 8C 00`

✅ Primena na poruke i fajlove:
- `iv` su **3 bajta** (big-endian) koji daju 22-bitni broj frejma. Gornja 2 bita su `0`.
- Za jednu poruku ili fajl generator se inicijalizuje **jednom** i ključni niz teče neprekidno (ne restartuje se na 114 ili 228 bitova kao u GSM-u).
- `šifrat = otvoreni tekst XOR ključni niz`

### XTEA-OFB 🟡

- Blok 64 bita, ključ 128 bita, **32 ciklusa** (64 Feistel runde), delta `0x9E3779B9`.
- Bajtovi se u 32-bitne reči (blok i ključ) pretvaraju **big-endian**.
- `iv` je **8 bajtova**.
- OFB: `O1 = E(iv)`, `Oi = E(O(i-1))`, `Ci = Pi XOR Oi`. Od poslednjeg `Oi` koristi se samo onoliko bajtova koliko treba.

## 7. File System Watcher 🟡

1. A šalje `fswStart`.
2. B prati svoj unapred podešeni folder i svaki novi fajl šalje kao običan `file` frejm.
3. A šalje `fswStop` i B prestaje sa praćenjem.

## 8. Bezbednost na prijemu 🟡

- Iz `fileName` uzmite samo ime fajla, bez putanje.
- Odbacite negativan `encryptedSize` i neispravan frejm, pa zatvorite konekciju.

## 9. Greške 🟡

- Nepoznat algoritam, heš koji se ne slaže ili nepostojeći FSW folder: primalac šalje `error`, a konekcija ostaje otvorena. Kod nepoznatog algoritma prvo pročita ceo frejm (payload i heš).
- Neispravan frejm (pogrešan magic, verzija ili dužina): konekcija se zatvara.
- Na primljen `error` se ne odgovara novim `error` frejmom.

## 10. Poznata ograničenja

- Header nije zaštićen hešom, pa izmene u njemu (npr. `fileName` ili `iv`) ne moraju biti otkrivene.
- A5/1 ima samo 22-bitni `iv`: posle nekoliko hiljada poruka sa istim ključem verovatno je da se neki `iv` ponovi.
- DH nema proveru identiteta (vidi deo 5).

## 11. Redosled testiranja

1. Test vektori za A5/1, XTEA i BLAKE-256 lokalno.
2. `hello` i `keyExchange`: obe strane dobijaju isto `K`.
3. Kratka poruka (latinica i ćirilica), pa prazna poruka.
4. Mali fajl, pa veliki binarni fajl (uporediti originale).
5. `fswStart` i `fswStop`.
