# CipherLink protokol (verzija 1)

Ovaj dokument opisuje šta dve aplikacije moraju isto da rade da bi razmenjivale poruke i fajlove, bez obzira na tehnologiju.

Algoritmi (kombinacija 7): **A5/1**, **XTEA u OFB modu**, **BLAKE**.

**Status:**
- ✅ **Utvrđeno**: već postoji u kodu.
- 🟡 **Predlog**: još nije u kodu.

Pre testiranja treba da se dogovorimo o svemu, i o onome što je već u kodu.

## 1. Konekcija ✅

- Jedan TCP socket. Jedna strana sluša, druga se povezuje. Podrazumevani port je `5000` i može da se promeni.
- Obe strane šalju i primaju u bilo kom trenutku.
- Frejmovi se šalju celi, jedan za drugim, bez mešanja delova dva frejma.
- Između dva frejma nema vremenskog ograničenja. Kada frejm krene, pauza duža od **30 s** zatvara konekciju.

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
| `sender` | string | da | ime pošiljaoca, ne sme biti prazno |
| `timestamp` | string | da | ISO 8601 sa zonom, npr. `2026-12-22T14:05:00+01:00`; delovi sekunde su opcioni i primalac prihvata oba oblika |
| `encryptedSize` | broj | da | dužina payload-a u bajtovima |
| `algorithm` | string | za `text` i `file` | primenjeni algoritam |
| `fileName` | string | za `file` | originalni naziv sa ekstenzijom |
| `iv` | string | za `text` i `file` | Base64 |
| `hashAlgorithm` | string | ne | naziv heš funkcije; ako ga nema, podrazumeva se `BLAKE-256` |

- Nazivi polja su camelCase i razlikuju se velika i mala slova.
- Polja bez vrednosti se izostavljaju.
- Nepoznata polja primalac ignoriše.
- Koristite JSON biblioteku: specijalni znakovi, ćirilica i `+` (u `timestamp` i `iv`) mogu stići kao `\uXXXX` (npr. `\u002B`).

### Vrednosti za `type` ✅

| `type` | Payload | `encryptedSize` |
|---|---|---|
| `hello` | prazan | 0 |
| `keyExchange` | javni DH ključ | 256 |
| `text` | šifrovan UTF-8 tekst | dužina teksta u bajtovima |
| `file` | šifrovan sadržaj fajla | dužina fajla |
| `fswStart` | prazan | 0 |
| `fswStop` | prazan | 0 |
| `error` | opis greške, nešifrovan UTF-8 | najviše 4096 |

### Vrednosti za `algorithm` i `hashAlgorithm` ✅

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

## 4. Heš i integritet ✅

- Heš je **BLAKE-256** (32 bajta). To je originalni BLAKE, **ne** BLAKE2 ni BLAKE3.
- Računa se nad **payload-om onako kako putuje** (šifrovanim). Header ne ulazi u heš.
- Svaki frejm ima heš. Za prazan payload to je heš praznog niza.
- Primalac prvo proverava heš, pa tek onda dešifruje. Ako se heš ne slaže, odbacuje sadržaj i ne čuva fajl (🟡 za `text` i `file`).

## 5. Handshake i razmena ključa (Diffie-Hellman) ✅

### Redosled

Obe strane rade isto, bez obzira na to ko sluša:

1. Pošalji `hello`.
2. Sačekaj `hello` druge strane.
3. Pošalji `keyExchange`.
4. Sačekaj `keyExchange` druge strane i izračunaj ključ.

- Pre kraja handshake-a ne šalju se drugi frejmovi (osim `error`).
- Ceo handshake mora da se završi za **10 s**.
- `sender` iz `hello` je ime sagovornika.

### Parametri

- Grupa: **2048-bitna MODP grupa 14 iz RFC 3526**, `g = 2`.
- Payload za `keyExchange`: javni ključ kao tačno **256 bajtova, big-endian** (dopunjen nulama sleva).
- Primalac odbija javni ključ `y` ako je `y <= 1` ili `y >= p - 1`.
- Zajednička tajna `S` se zapisuje isto tako, na 256 bajtova.
- `K = BLAKE-256(S)`
- Ključ za XTEA su prvih **16 bajtova** od `K`, a za A5/1 **8 bajtova od 17. do 24.** (`K[16..23]`), da se ključevi ne preklapaju.
- Novi ključ za svaku konekciju. Isti ključ važi za oba smera.

Ovaj DH nema proveru identiteta, pa ne štiti od man-in-the-middle napada.

### Greške u handshake-u

Pogrešan `type`, heš koji se ne slaže, nepodržan `hashAlgorithm`, neispravan javni ključ ili payload veći od 4096 bajtova prekidaju handshake i **konekcija se zatvara**. Pre zatvaranja se, kada je moguće, šalje `error` sa opisom.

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

### XTEA-OFB ✅

- Blok 64 bita, ključ 128 bita, **32 ciklusa** (64 Feistel runde), delta `0x9E3779B9`.
- Bajtovi se u 32-bitne reči (blok i ključ) pretvaraju **big-endian**.
- `iv` je **8 bajtova**.
- OFB: `O1 = E(iv)`, `Oi = E(O(i-1))`, `Ci = Pi XOR Oi`. Od poslednjeg `Oi` koristi se samo onoliko bajtova koliko treba.

## 7. File System Watcher 🟡

1. A šalje `fswStart`.
2. B prati svoj unapred podešeni folder i svaki novi fajl šalje kao običan `file` frejm.
3. A šalje `fswStop` i B prestaje sa praćenjem.

## 8. Bezbednost na prijemu

- 🟡 Iz `fileName` uzmite samo ime fajla, bez putanje.
- ✅ Negativan `encryptedSize` i neispravan frejm se odbacuju, a konekcija se zatvara (vidi deo 9).

## 9. Greške

### Konekcija se zatvara ✅

- pogrešan magic, verzija, dužina headera ili dužina heša
- neispravan JSON ili nepoznat `type`
- nedostaje `type`, `sender`, `timestamp` ili `encryptedSize`
- `text` ili `file` bez `algorithm` ili `iv`, `file` bez `fileName`
- `encryptedSize` ne odgovara tipu (tabela u delu 3)
- bilo koja greška tokom handshake-a (deo 5)

### Šalje se `error`, konekcija ostaje otvorena 🟡

Važi posle handshake-a:

- nepoznat algoritam (primalac prvo pročita ceo frejm: payload i heš)
- heš koji se ne slaže
- nepostojeći FSW folder

Na primljen `error` se nikada ne odgovara novim `error` frejmom.

## 10. Poznata ograničenja

- Header nije zaštićen hešom, pa izmene u njemu (npr. `fileName` ili `iv`) ne moraju biti otkrivene.
- A5/1 ima samo 22-bitni `iv`: posle nekoliko hiljada poruka sa istim ključem verovatno je da se neki `iv` ponovi.
- DH nema proveru identiteta (vidi deo 5).

## 11. Test vektori

Sve vrednosti su heksadecimalne. Bajtovi se pišu redom kojim idu kroz mrežu.

### BLAKE-256

| Ulaz | Heš |
|---|---|
| prazan niz | `716F6E863F744B9AC22C97EC7B76EA5F5908BC5B2F67C61510BFC4751384EA7A` |
| 1 bajt `00` | `0CE8D4EF4DD7CD8D62DFDED9D4EDB0A774AE6A41929A74DA23109E8F11139C87` |
| 72 bajta `00` | `D419BAD32D504FB7D44D460C42C5593FE544FA4C135DEC31E21BD9ABDCC22D41` |

### XTEA (jedan blok)

- ključ: `000102030405060708090A0B0C0D0E0F`
- otvoreni blok: `4142434445464748` (`ABCDEFGH`)
- šifrat: `497DF3D072612CB5`

### XTEA-OFB

- ključ: `000102030405060708090A0B0C0D0E0F`
- `iv`: `0001020304050607`
- tekst: `CipherLink test 2027` (20 bajtova)
- šifrat: `BCAC5D78C5624D62C26B96C6B8B5BAF00A55E75A`

### Izvođenje ključeva i A5/1

- `S`: 256 bajtova `00 01 02 ... FF` (samo za test)
- `K`: `ECC9D48E2073E5F84ECBB144A0D8398CEE6CEBECF33591511BC7BF6957D43A53`
- XTEA ključ: `ECC9D48E2073E5F84ECBB144A0D8398C`
- A5/1 ključ: `EE6CEBECF3359151`
- A5/1 `iv`: `000134`
- tekst: `CipherLink test 2027`
- A5/1 šifrat: `74116495056DEEBD39D82453057B322282CCC022`

## 12. Redosled testiranja

1. Test vektori iz dela 11, lokalno na obe strane.
2. `hello` i `keyExchange`: obe strane dobijaju isto `K`.
3. Kratka poruka (latinica i ćirilica), pa prazna poruka.
4. Mali fajl, pa veliki binarni fajl (uporediti originale).
5. `fswStart` i `fswStop`.
