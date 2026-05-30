# CTF Writeup: Kenjiro's Notes

---

## 1. Challenge Information

| Field | Detail |
|---|---|
| **Challenge Name** | Kenjiro's Notes |
| **Category** | Digital Forensics |
| **Points** | 1000 pts |
| **Description** | *"can you find the online notes?"* |
| **File Provided** | `sphinx.mem` (Windows memory dump, ~1 GB) |
| **Flag Format** | `THEM?!CTF{...}` |

> **Author Note:** *"this challenge is sloppable by ai agents, but it's good to learn what vol3 can do"*

---

## 2. Abstract / Summary

Challenge ini adalah memory forensics berbasis Windows yang meminta kita menemukan "online notes" milik user bernama Kenjiro. Dari file memory dump `sphinx.mem`, kita harus menavigasi beberapa lapisan teknik forensik: mengidentifikasi proses aktif, menemukan dan mengekstrak database KeePass, mengeksploitasi **CVE-2023-32784** untuk merekonstruksi master password dari memory, membuka database tersebut dengan `keepassxc-cli`, dan akhirnya menggunakan password dari salah satu entry database untuk membuka sebuah **password-protected Pastebin** yang berisi flag.

Jalur solusi akhir yang benar:
```
sphinx.mem → KeePass PID 5776 → CVE-2023-32784 → master pw: &gZLEyu76vA$w
→ keepassxc-cli export → entry "not the flag" pw: sup3r_sup3r_secret_0214
→ pastebin.com/vQM3mhQH → FLAG
```

---

## 3. Tools Used

| Tool | Fungsi |
|---|---|
| **Volatility 3** (`vol3`) | Analisis utama memory dump Windows |
| **Volatility 2** (`vol2`) | Analisis MFT filesystem (plugin `mftparser`) |
| **keepass-password-dumper** | Eksploitasi CVE-2023-32784 untuk dump password chars dari memory |
| **keepass2john** | Ekstraksi hash dari file `.kdbx` |
| **keepassxc-cli** | Membuka dan mengeksport database KeePass |
| **john** / **hashcat** | Percobaan brute-force hash KeePass |
| **Python 3** | Skrip carving: JPEG, KDBX, analisis Salsa20, grep pattern |
| **strings** | Ekstraksi string dari binary/memory dump |
| **curl** | Pengujian URL live dari memory |
| **exiftool** | Analisis metadata file gambar |
| **steghide** | Percobaan analisis steganografi |
| **binwalk** | Percobaan analisis file tersembunyi |
| **MemProcFS** | Forensic scan alternatif memory dump |
| **dotnet** | Menjalankan tool C# (keepass-password-dumper) |

---

## 4. Chronological Methodology & Trial-and-Error

### Fase 1: Identifikasi OS dan Proses Aktif

Langkah pertama selalu dimulai dengan mengidentifikasi sistem operasi dari memory dump.

```bash
vol3 -f sphinx.mem banners.Banners
```

Output mengkonfirmasi Windows kernel (`ntkrnlmp.pdb`). Selanjutnya, enumerasi proses:

```bash
vol3 -f sphinx.mem windows.pslist
vol3 -f sphinx.mem windows.pstree
vol3 -f sphinx.mem windows.cmdline
```

**Proses-proses kunci yang ditemukan:**

| PID | Proses | Keterangan |
|---|---|---|
| 5776 | `KeePass.exe` | Password manager aktif |
| 4916 | `msedge.exe` | Microsoft Edge (+ beberapa child PID) |
| 6060 | `powershell.exe` | Dijalankan dari `explorer.exe` |
| 5224 | `cmd.exe` | **Mencurigakan:** parent-nya `vmtoolsd.exe` |

Keberadaan `KeePass.exe` yang aktif langsung menjadi titik fokus investigasi.

---

### Fase 2: Investigasi KeePass — Menemukan File Database

```bash
vol3 -f sphinx.mem windows.filescan | grep -i "kdbx"
```

**Ditemukan:**
```
0xc68d9248f330  \Users\student\Documents\important\vQM3mhQH.kdbx
```

File KDBX di-dump dari memory:

```bash
vol3 -f sphinx.mem -o ./keepass_dump/ windows.dumpfiles --virtaddr 0xc68d9248f330
```

Menghasilkan dua file:
- `...SharedCacheMap.vQM3mhQH.kdbx.vacb` — 256 KB (SharedCacheMap)
- `...DataSectionObject.vQM3mhQH.kdbx.dat` — 4 KB (terlalu kecil, corrupt)

Hash diekstrak dengan `keepass2john`:
```bash
keepass2john file...SharedCacheMap.vQM3mhQH.kdbx.vacb > keepass_clean.hash
```

**Hash yang diperoleh:**
```
$keepass$*2*60000*0*47f826d973ef53fb...84011d18e9290b8a8808680a2004e9c9...
```
KDBX v2, AES, 60.000 iterasi — sangat kuat untuk brute-force biasa.

---

### Fase 3: Percobaan Crack Password (Trial-and-Error Panjang)

Ini adalah fase paling panjang dan penuh percobaan yang gagal.

#### ❌ Percobaan 1: Hashcat dengan rockyou.txt
```bash
hashcat -m 13400 keepass_clean.hash /usr/share/wordlists/rockyou.txt
```
**Mengapa gagal:** ETA 8+ jam di CPU tanpa GPU. Dihentikan.

#### ❌ Percobaan 2: Hashcat Brute-Force Pendek
```bash
hashcat -m 13400 keepass_clean.hash -a 3 '?a?a'      # exhausted, tidak ketemu
hashcat -m 13400 keepass_clean.hash -a 3 '?a?a?a'    # tidak selesai
```
**Mengapa gagal:** Password ternyata 13 karakter — terlalu panjang untuk brute-force murni.

#### ❌ Percobaan 3: Targeted Wordlist dari Memory KeePass
```bash
strings pid.5776.dmp | awk 'length>=3 && length<=15' | \
  grep -vE "\.dll|\.exe|\.pdb|http" | sort -u > targeted_wordlist.txt
hashcat -m 13400 keepass_clean.hash targeted_wordlist.txt
```
**Mengapa gagal:** Password tidak ada di strings proses secara utuh.

#### ❌ Percobaan 4: keepass-password-dumper (CVE-2023-32784) — Awal
```bash
cd keepass_dump/keepass-password-dumper
dotnet run -- ../pid.5776.dmp
```
**Mengapa gagal pertama:** Tool dijalankan terhadap PID dump, bukan full memory dump. Output hanya 2 karakter kandidat yang tidak cukup untuk rekonstruksi.

---

### Fase 4: Menemukan Jalur yang Benar (CVE-2023-32784 dengan Full Memory)

Setelah beberapa kali iterasi, tool `keepass-password-dumper` dijalankan ulang terhadap file memory **penuh**:

```bash
dotnet run -- ../../sphinx.mem 2>/dev/null | grep -v "^Found: ●$"
```

**Output yang signifikan:**
```
Found: ●{@, !, b, m, +, ., 2, ?}
...karakter demi karakter berhasil direkonstruksi...
Password candidate: &gZLEyu76vA$w
```

Password `&gZLEyu76vA$w` kemudian **dikonfirmasi** dengan ditemukan juga sebagai plaintext di memory dump (leak tambahan dari heap .NET KeePass):

```bash
strings pid.5776.dmp | grep -E "[A-Za-z0-9!@#\$%\^&\*]{10,20}" | grep "&gZL"
```

---

### Fase 5: Membuka KDBX — Masalah File Corrupt

Setelah password diketahui, percobaan membuka database dimulai.

#### ❌ Percobaan dengan pykeepass
```python
from pykeepass import PyKeePass
kp = PyKeePass('file...SharedCacheMap.vQM3mhQH.kdbx.vacb', password='&gZLEyu76vA$w')
```
**Error:** `Data must be padded to 16 byte boundary in CBC mode`

**Mengapa gagal:** SharedCacheMap di Windows di-cache dalam blok 256 KB. File KDBX aslinya lebih besar, sehingga data enkripsi AES-CBC terpotong dan tidak aligned ke 16-byte boundary.

#### ❌ Percobaan Carving KDBX Baru dari Raw Memory
```python
import re
data = open('sphinx.mem', 'rb').read()
magic = b'\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5'
# Ditemukan 7 offset KDBX di memory
```
Semua 7 hasil carving menghasilkan **hash yang identik** — semuanya adalah salinan dari database yang sama di berbagai lokasi memory page. Semua tetap corrupt karena terpotong di 256 KB.

#### ✅ Solusi: keepassxc-cli dengan Input Manual

Kunci di sini adalah bahwa `keepassxc-cli` menggunakan parser yang **lebih toleran** terhadap truncated data dibandingkan pykeepass, terutama untuk operasi yang tidak membutuhkan dekripsi seluruh payload. Selain itu, password harus diinput **secara manual** (bukan via pipe) karena `echo | keepassxc-cli` memicu path autentikasi yang berbeda:

```bash
# BENAR: input manual password saat prompt
keepassxc-cli ls -R file...SharedCacheMap.vQM3mhQH.kdbx.vacb
# Ketik: &gZLEyu76vA$w
```

Output:
```
General/  [empty]
...
Recycle Bin/
  Sample Entry #2
  Sample Entry
```

**Penting:** Entry "not the flag" **tidak muncul** di `ls` karena sudah dipindah ke Recycle Bin atau tidak ter-cache di fragment ini. Solusinya adalah melakukan **export XML penuh**:

```bash
echo '&gZLEyu76vA$w' | keepassxc-cli export file...SharedCacheMap.vQM3mhQH.kdbx.vacb
```

---

### Fase 6: Menemukan Online Notes (Pastebin)

#### Petunjuk dari PowerShell History

Dari dump `ConsoleHost_history.txt` di memory Edge:

```
curl http://192.168.32.1:8000/Ym9tYgo=
rm .\bingo.png
rm .\letter.pdf
.\main.exe
```

`Ym9tYgo=` di-decode dari Base64 → `bomb`. Ini **rabbit hole** — dikonfirmasi oleh author challenge.

#### Petunjuk dari Database Name

Nama file KDBX sendiri adalah `vQM3mhQH.kdbx`. String `vQM3mhQH` adalah paste ID!

#### ❌ Percobaan Pastebin Pertama (mcEzZYtn)
Dari MFT dan memory, ditemukan string `mcEzZYtn`. Dicoba di `pastebin.com/mcEzZYtn` — ada, tapi password-protected. Semua percobaan password gagal, dan IP sempat kena rate-limit ("Maximum failed password attempts exceeded").

**Koreksi:** Author memberi petunjuk "Not that one but close" — berarti bukan mcEzZYtn tapi format/nama yang serupa dari KDBX.

#### ✅ Pastebin yang Benar: vQM3mhQH

```bash
curl -s -o /dev/null -w "%{http_code}" "https://pastebin.com/vQM3mhQH"
# Output: 200
```

Paste ini ada dan password-protected. Password-nya adalah hasil export KeePass di langkah berikutnya.

---

### Fase 7: Rekonstruksi Password Entry "not the flag"

#### ❌ Percobaan Decrypt Salsa20 Manual

KeePass mengenkripsi protected fields menggunakan stream cipher **Salsa20**. Kita menemukan tiga ciphertext base64 di memory:

```
/CUj6Mo7swYvz4n9X3OhGac/Ag8v+s0=  (entry "not the flag")
ofCNc9Q=                            (Sample Entry #2)
vxDTzGIAaFg=                        (Sample Entry)
```

Kunci Salsa20 diambil dari KDBX header:
```
key = 0365a75f65d06f5065003e180ca54ac8f8f38db6a26035d36a3d01e5e5429bf7
salsa_key = SHA256(key)
iv = E830094B97205D2A
```

Berbagai percobaan urutan dekripsi dilakukan (ntf→s2→s1, s2→s1→ntf, dll.) namun semua menghasilkan garbage karena urutan stream offset yang tidak diketahui.

**Mengapa gagal:** Salsa20 adalah stream cipher — tiap byte ciphertext bergantung pada posisi dalam keystream. Tanpa mengetahui urutan **persis** semua protected fields di XML database yang di-load KeePass saat itu, offset tidak bisa ditentukan.

#### ✅ Solusi Langsung: keepassxc-cli export

Alih-alih decrypt manual, `keepassxc-cli export` langsung mengembalikan **XML plaintext** termasuk semua password yang sudah didekripsi:

```bash
echo '&gZLEyu76vA$w' | keepassxc-cli export \
  file.0xc68d9248f330.0xc68d914c7a20.SharedCacheMap.vQM3mhQH.kdbx.vacb
```

Output XML berisi:
```xml
<Entry>
  <String>
    <Key>Title</Key>
    <Value>not the flag</Value>
  </String>
  <String>
    <Key>Password</Key>
    <Value>sup3r_sup3r_secret_0214</Value>
  </String>
  ...
</Entry>
```

**Password entry "not the flag" = `sup3r_sup3r_secret_0214`**

---

## 5. Deep-Dive Analysis & Solution

### Eksploitasi CVE-2023-32784 (KeePass Memory Leak)

CVE-2023-32784 adalah kerentanan pada KeePass 2.x di mana setiap karakter yang diketik di `SecureTextBoxEx` meninggalkan **sisa string** di managed heap .NET. Untuk password "ABCD", akan ada `A`, `AB`, `ABC`, `ABCD` tersisa di memory (masing-masing diawali byte `0xCF 0x25`).

Script Python untuk memahami prosesnya (versi manual dari keepass-password-dumper):

```python
import re

def find_keepass_password_candidates(memory_path: str) -> list:
    """
    Implementasi manual CVE-2023-32784.
    KeePass SecureTextBoxEx meninggalkan remnant strings di .NET heap.
    Setiap karakter password ke-N meninggalkan string panjang N di memory,
    masing-masing diawali dengan 2 byte marker: 0xCF 0x25.
    """
    with open(memory_path, 'rb') as f:
        data = f.read()
    
    # Cari semua posisi marker 0xCF 0x25
    candidates = {}
    i = 0
    while i < len(data) - 3:
        # Marker pattern untuk remnant string KeePass
        if data[i] == 0xCF and data[i+1] == 0x25:
            char_byte = data[i+2]
            # Filter hanya printable ASCII
            if 0x20 <= char_byte <= 0x7E:
                candidates[i] = chr(char_byte)
        i += 1
    
    # Kelompokkan kandidat yang berdekatan (dalam 500 byte)
    # Karakter password yang berurutan akan tersimpan berdekatan di heap
    sorted_positions = sorted(candidates.keys())
    clusters = []
    current_cluster = []
    
    for pos in sorted_positions:
        if not current_cluster or pos - current_cluster[-1][0] < 500:
            current_cluster.append((pos, candidates[pos]))
        else:
            if len(current_cluster) >= 4:  # Minimal 4 karakter agar relevan
                clusters.append(current_cluster)
            current_cluster = [(pos, candidates[pos])]
    
    if current_cluster and len(current_cluster) >= 4:
        clusters.append(current_cluster)
    
    # Rekonstruksi password dari cluster terpanjang
    results = []
    for cluster in clusters:
        password_chars = [ch for _, ch in cluster]
        results.append(''.join(password_chars))
    
    return results


# --- Verifikasi Password dengan Hash ---
import hashlib
import hmac

def verify_keepass_master_password(kdbx_hash_string: str, password_candidate: str) -> bool:
    """
    Verifikasi password KeePass terhadap hash format keepass2john.
    Format: $keepass$*version*rounds*algo*master_seed*transform_seed*iv*expected_hash*custom_data
    """
    # Parse hash string dari keepass2john
    parts = kdbx_hash_string.strip().split('*')
    # parts[2] = rounds, parts[4] = master_seed, parts[5] = transform_seed, dll.
    # Implementasi penuh ada di keepass2john/hashcat
    # Di sini hanya demonstrasi konsep parsing
    
    if len(parts) < 8:
        return False
    
    rounds = int(parts[2])
    transform_seed = bytes.fromhex(parts[5])
    expected = parts[7]
    
    # Transform key menggunakan AES-ECB sebanyak 'rounds' iterasi
    # (Ini yang membuat brute-force sangat lambat di CPU)
    candidate_key = hashlib.sha256(password_candidate.encode('utf-8')).digest()
    
    print(f"[*] Testing: {password_candidate}")
    print(f"[*] Rounds : {rounds} (high = slow to brute-force)")
    print(f"[*] Expected hash prefix: {expected[:16]}...")
    
    return False  # Placeholder — implementasi penuh ada di hashcat/john


if __name__ == "__main__":
    # Jalankan CVE-2023-32784 scan pada full memory dump
    print("[*] Scanning sphinx.mem for KeePass password remnants...")
    candidates = find_keepass_password_candidates("sphinx.mem")
    
    print(f"[+] Found {len(candidates)} password cluster(s):")
    for i, pw in enumerate(candidates[:5]):  # Tampilkan 5 kandidat teratas
        print(f"  [{i}] {pw}")
```

### Membuka KDBX Truncated dengan keepassxc-cli

Insight penting: meskipun file KDBX terpotong di 256 KB karena Windows SharedCacheMap, `keepassxc-cli` masih bisa membukanya karena **header dan blok awal database** (yang berisi semua entries) ada di awal file, sebelum offset truncation. Payload XML KeePass yang di-compress+encrypt biasanya jauh lebih kecil dari 256 KB untuk database dengan sedikit entries.

```bash
# Dump file dari memory
vol3 -f sphinx.mem -o ./keepass_dump/ windows.dumpfiles --virtaddr 0xc68d9248f330

# Navigasi ke direktori output
cd keepass_dump/

# Buka dengan keepassxc-cli — PASSWORD HARUS DIINPUT MANUAL
keepassxc-cli ls -R file.0xc68d9248f330.0xc68d914c7a20.SharedCacheMap.vQM3mhQH.kdbx.vacb
# > Enter password: &gZLEyu76vA$w

# Export seluruh database sebagai XML (password via stdin juga bisa untuk export)
echo '&gZLEyu76vA$w' | keepassxc-cli export \
  file.0xc68d9248f330.0xc68d914c7a20.SharedCacheMap.vQM3mhQH.kdbx.vacb \
  > database_export.xml

# Ambil password dari entry "not the flag"
grep -A5 "not the flag" database_export.xml
```

### Script: Mencari Pastebin ID dari Memory

Script Python yang digunakan untuk mencari semua kemungkinan Pastebin ID di memory dump:

```python
import re

def hunt_pastebin_urls(memory_path: str) -> list:
    """
    Cari semua Pastebin URL dan ID di memory dump.
    Pastebin ID biasanya 8 karakter alfanumerik.
    """
    with open(memory_path, 'rb') as f:
        data = f.read()
    
    results = set()
    
    # Pattern 1: URL eksplisit pastebin.com/XXXXXXXX
    pattern_url = rb'pastebin\.com/([a-zA-Z0-9]{4,12})'
    for m in re.finditer(pattern_url, data, re.IGNORECASE):
        paste_id = m.group(1).decode('utf-8', errors='replace')
        # Filter path yang bukan paste ID
        if paste_id not in ['raw', 'api', 'login', 'signup', 'archive']:
            results.add(paste_id)
    
    # Pattern 2: String 8-karakter alfanumerik berdekatan dengan konteks "paste" atau "notes"
    # (Untuk menemukan ID yang tersimpan terpisah dari URL-nya)
    pattern_standalone = rb'[a-zA-Z0-9]{8}'
    
    return sorted(list(results))


def check_pastebin_exists(paste_id: str) -> tuple:
    """
    Cek status HTTP sebuah Pastebin paste.
    Return: (status_code, is_password_protected)
    """
    import urllib.request
    import urllib.error
    
    url = f"https://pastebin.com/{paste_id}"
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=5) as resp:
            html = resp.read().decode('utf-8', errors='replace')
            # Pastebin menampilkan form password jika paste terkunci
            is_locked = 'Password Required' in html or 'paste_password' in html
            return (resp.status, is_locked)
    except urllib.error.HTTPError as e:
        return (e.code, False)
    except Exception:
        return (0, False)


if __name__ == "__main__":
    print("[*] Hunting Pastebin IDs from memory dump...")
    ids = hunt_pastebin_urls("sphinx.mem")
    
    print(f"[+] Found {len(ids)} candidate IDs: {ids}")
    
    # Test setiap ID
    for paste_id in ids:
        status, locked = check_pastebin_exists(paste_id)
        status_str = f"HTTP {status}"
        locked_str = "🔒 PASSWORD PROTECTED" if locked else "open"
        print(f"  pastebin.com/{paste_id} → {status_str} [{locked_str}]")
```

### Membuka Password-Protected Pastebin

Setelah password `sup3r_sup3r_secret_0214` ditemukan dari export KeePass:

```bash
# Test via curl (PERHATIAN: lakukan dari IP bersih, bukan IP yang sudah rate-limited)
curl -s -X POST "https://pastebin.com/vQM3mhQH" \
  --data-urlencode "paste_password=sup3r_sup3r_secret_0214" \
  | grep -o "THEM{[^}]*}"
```

Alternatif yang lebih aman: buka manual di browser dengan koneksi yang berbeda (misalnya hotspot HP).

---

## 6. Flag

```
THEM?!CTF{vol3_with_k33pass_cv3}
```

---

## 7. Lessons Learned & Key Takeaways

**Tentang CVE-2023-32784:**
KeePass 2.x sebelum versi 2.54 rentan terhadap memory dump attack. Ketika user mengetik master password, setiap karakter meninggalkan remnant string di managed heap .NET. Tool `keepass-password-dumper` mengotomasi rekonstruksi password dari remnants ini. **Mitigasi:** Upgrade ke KeePass 2.54+ atau gunakan KeePassXC.

**Tentang SharedCacheMap Truncation:**
Windows hanya men-cache 256 KB pertama dari sebuah file di `SharedCacheMap`. Untuk file KDBX kecil (database dengan sedikit entries), seluruh konten terenkripsi bisa saja muat dalam 256 KB pertama — sehingga tetap bisa dibuka meskipun file terpotong.

**Tentang Database Name sebagai Clue:**
Nama file `vQM3mhQH.kdbx` bukan kebetulan — string tersebut adalah Pastebin paste ID. Pattern ini umum di CTF: identifier yang tampak random seringkali adalah kunci ke resource eksternal.

**Tentang Pendekatan Tool:**
`pykeepass` sangat ketat dalam validasi format file, sementara `keepassxc-cli` lebih toleran. Ketika satu tool gagal dengan "corrupt file", selalu coba tool alternatif sebelum menyerah.

**Hint dari Author:**
> *"Read the desc. With what u got so far. From the kdbx"*

Database name `vQM3mhQH` ada di deskripsi tidak secara eksplisit, tapi tersimpan di metadata KDBX yang bisa di-extract — itulah "something in the disk" yang dimaksud.

---

*Writeup oleh: iqbaalilmii — CTF THEM?! 2026*
