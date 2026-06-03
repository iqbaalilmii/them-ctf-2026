# Writeup — Master Steganography
**CTF:** THEM?!CTF  
**Category:** Forensics  
**Challenge Name:** Master Steganography  
**Flag:** `THEM?!CTF{w0w_1_gu3ss_y0u_4r3_4_m4st3r_4t_st3g4n0gr4phy}`

---

## Deskripsi Challenge

Diberikan sebuah file gambar bernama `encode.png`. Tidak ada hint eksplisit mengenai tool yang digunakan. Berdasarkan komentar dari author (Vxmp) di Discord post-CTF, challenge ini di-solve menggunakan **SteganoGAN** — sebuah tool steganografi berbasis deep learning / GAN.

> *"use SteganoGAN tool (it is rlly hard to use even for the author himself)"*  
> *"i used python steganogan"*  
> *"used default pretrained model 😭"*

Author sendiri mengakui bahwa tidak ada indikasi kuat ke tool yang benar, dan challenge ini tergolong **guessy**.

---

## Reconnaissance

### Cek LSB Distribution

Sebelum mencoba tool apapun, dilakukan analisis distribusi LSB (Least Significant Bit) untuk memastikan gambar memang mengandung data tersembunyi.

```python
from PIL import Image
import numpy as np

img = np.array(Image.open('encode.png').convert('RGB')).astype(float)
lsb = img.astype(int) % 2

print('LSB mean per channel (R,G,B):',
      lsb[:,:,0].mean(), lsb[:,:,1].mean(), lsb[:,:,2].mean())

for ch, name in enumerate(['R','G','B']):
    vals = lsb[:,:,ch].flatten()
    zeros = (vals == 0).sum()
    ones  = (vals == 1).sum()
    total = len(vals)
    print(f'Channel {name}: 0s={zeros} ({zeros/total:.3f}), 1s={ones} ({ones/total:.3f})')
```

**Output:**
```
LSB mean per channel (R,G,B): 0.5005 0.5028 0.4968
Dimensi gambar: (256, 256, 3)
Channel R: 0s=32731 (0.499), 1s=32805 (0.501)
Channel G: 0s=32579 (0.497), 1s=32957 (0.503)
Channel B: 0s=32973 (0.503), 1s=32563 (0.497)
```

LSB mean ~0.5 di semua channel mengonfirmasi bahwa **ada data tersembunyi** di dalam gambar. Distribusi seragam (50/50 antara 0 dan 1) adalah tanda khas steganografi berbasis neural network seperti SteganoGAN.

---

## Tool: SteganoGAN

**SteganoGAN** adalah tool steganografi yang menggunakan arsitektur GAN (Generative Adversarial Network) untuk menyembunyikan pesan di dalam gambar. Pipeline encode/decode-nya:

- **Encode:** `text` → `zlib.compress` → `RSCodec(250).encode` → embed ke pixel gambar via neural network encoder
- **Decode:** extract bits via neural network decoder → `RSCodec(250).decode` → `zlib.decompress` → `text`

Repository asli: [DAI-Lab/SteganoGAN](https://github.com/DAI-Lab/SteganoGAN)

---

## Percobaan & Kegagalan

### Kegagalan #1 — Instalasi dari Repo Original (DAI-Lab)

Repo original DAI-Lab mengunci dependency di PyTorch `1.0.0` dan Python 3.5–3.7. Di Python 3.13 modern, instalasi langsung gagal total karena incompatibility.

### Kegagalan #2 — Menemukan Fork MisterCioffi

Ditemukan fork [MisterCioffi/SteganoGAN](https://github.com/MisterCioffi/SteganoGAN) yang memiliki commit terbaru di `Stegano.ipynb` dengan pesan *"aggiustata loss di wasserstein"* (Italia: "memperbaiki Wasserstein loss"). Fork ini terlihat lebih aktif dan sudah melakukan beberapa patch kompatibilitas.

```bash
git clone https://github.com/MisterCioffi/SteganoGAN.git
cd SteganoGAN
python3 -m venv venv
source venv/bin/activate
```

### Kegagalan #3 — `setup.py` Format Versi Rusak

`pip install -e .` gagal karena format versi di `setup.py` tidak valid untuk `setuptools` modern:

```
error: numpy>=1.15.4<1.16.0
       ~~~~~~~~^
Expected comma (within version specifier)
```

**Fix:** Hapus semua version constraint di `install_requires` via Python script, lalu install ulang:

```python
import re
# Hapus batasan versi yang tidak valid (format >=x.x<y.y tanpa koma)
code = re.sub(r'install_requires\s*=\s*\[.*?\]', clean_reqs, code, flags=re.DOTALL)
```

```bash
pip install -e .  # Berhasil, ~19 menit karena download PyTorch + CUDA toolkit
```

### Kegagalan #4 — `ERROR: 'Adam' object has no attribute 'defaults'`

```bash
steganogan decode encode.png
# ERROR: 'Adam' object has no attribute 'defaults'
```

Ini terjadi karena model pre-trained SteganoGAN dibuat dengan PyTorch lama, di mana optimizer `Adam` menyimpan konfigurasi dengan struktur berbeda. PyTorch modern tidak bisa deserialize objek tersebut.

**Fix (monkey-patch runtime):** Patch `__setstate__` dari `torch.optim.Optimizer` sebelum model di-load:

```python
import torch.optim

_orig = torch.optim.Optimizer.__setstate__
def _safe(self, state):
    if isinstance(state, dict) and 'defaults' not in state:
        state['defaults'] = {}
    try: _orig(self, state)
    except: pass

torch.optim.Optimizer.__setstate__ = _safe
torch.optim.Adam.__setstate__ = _safe
```

### Kegagalan #5 — `Failed to find message` di Semua Model

Setelah error Adam teratasi, semua 3 model pre-trained (`dense`, `basic`, `residual`) mengembalikan:

```
Failed to find message.
```

Berbagai pendekatan dicoba:
- Raw bit dump tanpa threshold → semua noise
- Mencari zlib magic bytes (`78 9c`) di raw output → tidak ditemukan yang valid
- Menggunakan `research/I2.png` sebagai target → sama saja

Sempat diduga model yang dipakai adalah custom trained, bukan pre-trained. Setelah dikonfirmasi ke author bahwa dia memakai **default pre-trained model**, dicurigai ada bug lain.

### Kegagalan #6 — Root Cause: Breaking Change di `reedsolo` API

Dilakukan investigasi pada `steganogan/utils.py`, ditemukan fungsi `bytearray_to_text`:

```python
def bytearray_to_text(x):
    """Apply error correction and decompress"""
    try:
        text = rs.decode(x)          # <-- BUG DI SINI
        text = zlib.decompress(text)
        return text.decode("utf-8")
    except BaseException:
        return False
```

Kode ini mengasumsikan `rs.decode()` mengembalikan `bytes`. Namun di `reedsolo >= 1.0`, API-nya berubah — `rs.decode()` sekarang mengembalikan **namedtuple** `(decoded, msgecc, errata_pos)`, bukan bytes langsung.

**Verifikasi:**
```python
from reedsolo import RSCodec
rs = RSCodec(250)
test = rs.encode(bytearray(b'test'))
result = rs.decode(test)
print(type(result))
# Output: <class 'tuple'>
# (bytearray(b'test'), bytearray(b'test\x1aK...'), bytearray(b''))
```

Karena `zlib.decompress(tuple)` selalu gagal secara silent (`except BaseException: return False`), maka `bytearray_to_text` selalu return `False` — dan akhirnya `decode()` selalu raise `ValueError('Failed to find message.')`.

---

## Solusi

### Step 1 — Patch `bytearray_to_text` di `utils.py`

```python
with open('steganogan/utils.py', 'r') as f:
    code = f.read()

old = '''    try:
        text = rs.decode(x)
        text = zlib.decompress(text)
        return text.decode("utf-8")
    except BaseException:
        return False'''

new = '''    try:
        result = rs.decode(x)
        # reedsolo >= 1.0 returns namedtuple, not bytes
        if isinstance(result, tuple):
            text = bytes(result[0])
        else:
            text = bytes(result)
        text = zlib.decompress(text)
        return text.decode("utf-8")
    except BaseException:
        return False'''

code = code.replace(old, new)
with open('steganogan/utils.py', 'w') as f:
    f.write(code)
```

### Step 2 — Decode `encode.png`

```python
import torch, torch.optim, warnings
warnings.filterwarnings('ignore')

# Patch Adam optimizer compatibility
_orig = torch.optim.Optimizer.__setstate__
def _safe(self, state):
    if isinstance(state, dict) and 'defaults' not in state:
        state['defaults'] = {}
    try: _orig(self, state)
    except: pass
torch.optim.Optimizer.__setstate__ = _safe
torch.optim.Adam.__setstate__ = _safe

from steganogan import SteganoGAN

model = SteganoGAN.load(architecture='dense')
result = model.decode('encode.png')
print(result)
```

**Output:**
```
cGFzdGViaW5fYUxVcGc3Rks=
```

### Step 3 — Decode Base64

```bash
echo "cGFzdGViaW5fYUxVcGc3Rks=" | base64 -d
# Output: pastebin_aLUpg7FK
```

### Step 4 — Buka Pastebin

Mengakses `https://pastebin.com/aLUpg7FK`:

```
THEM?!CTF{w0w_1_gu3ss_y0u_4r3_4_m4st3r_4t_st3g4n0gr4phy}
```

---

## Summary Alur Solve

```
encode.png
    │
    ▼
SteganoGAN dense (pretrained)
[dengan patch Adam + reedsolo]
    │
    ▼
"cGFzdGViaW5fYUxVcGc3Rks="
    │
    ▼
base64 decode
    │
    ▼
"pastebin_aLUpg7FK"
    │
    ▼
https://pastebin.com/aLUpg7FK
    │
    ▼
THEM?!CTF{w0w_1_gu3ss_y0u_4r3_4_m4st3r_4t_st3g4n0gr4phy}
```

---

## Root Cause Summary

| Masalah | Penyebab | Fix |
|---|---|---|
| `Adam has no attribute 'defaults'` | PyTorch modern tidak bisa deserialize optimizer checkpoint lama | Monkey-patch `Optimizer.__setstate__` |
| `Failed to find message` | `reedsolo >= 1.0` return tuple, bukan bytes | Patch `bytearray_to_text` untuk handle tuple |

---

## Catatan

- Challenge ini sangat guessy — tidak ada indikasi kuat ke SteganoGAN, bahkan author sendiri mengakuinya
- Dua bug compatibility (PyTorch optimizer + reedsolo API) membuat challenge ini jauh lebih sulit dari yang seharusnya
- Tool yang "benar" hanyalah **default pre-trained dense model** dari SteganoGAN — tidak ada custom training
