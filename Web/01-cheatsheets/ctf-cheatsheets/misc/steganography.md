# Steganography — Hard CTF Misc Cheatsheet

> Data hidden in plain sight. Image / audio / video / text / archive / network — every container has its own quirks.
> CTF reality: 90% of stego challenges are solved by **running 5 tools in order on the file**: `file` → `exiftool` → `binwalk` → `strings` → `zsteg`/`stegsolve`. Hard CTF = a chain where the file looks clean to all 5, and you need to *know* which exotic technique fits the format. Optimize for **format fingerprinting** + **knowing the obscure tools**.

---

## 0. The CTF mental model (read this first)

Every stego challenge has 4 walls:

1. **Container wall** — what format is the file? (PNG, JPG, GIF, WAV, MP3, MP4, PDF, ZIP, TXT, binary blob.) Each container has its own hiding spots.
2. **Method wall** — *how* is data hidden? (LSB, EXIF, appended bytes, frequency domain, zero-width chars, file polyglot.)
3. **Key wall** — is there a passphrase/key needed? (steghide passphrase, XOR key, AES key.) Often crackable with stegseek + rockyou.
4. **Encoding wall** — once extracted, the raw bytes may still be encoded (base64, hex, XOR, cipher). Multi-stage challenges chain 3–5 walls.

Easy CTF = wall 1 only (just `strings file.png`). Hard CTF = walls 1+2+3+4 stacked (PNG with embedded ZIP, password = EXIF camera model, XOR-encrypted flag inside).

### The unified 5-step recon (ALWAYS do this first)

```bash
file challenge.png                       # confirm true format
exiftool challenge.png                   # metadata + comments
binwalk -e challenge.png                 # extract embedded files
strings -n 8 challenge.png | grep -i flag # ASCII search
zsteg -a challenge.png                   # LSB sweep (PNG/BMP)
```

This solves 70% of CTF stego challenges in <30 seconds. Don't skip.

### Signals it's a stego challenge

- File obviously contains an image/audio/etc. but the challenge text says "find the flag".
- File size doesn't match content (e.g., a 5MB "small icon").
- Hex dump shows two file headers (polyglot).
- Spectrogram of an audio file shows weird patterns.
- Image has unusual dimensions (e.g., 1×1000000) — likely dimension trick.
- Image looks plain but has invisible noise.
- Text has zero-width characters when you select-all.
- ZIP password-protected, smaller than expected (only metadata encrypted).

---

## 1. Universal identification flow

### 1.1 Always run, in order

```bash
file challenge.X                         # 1. true file type
exiftool challenge.X                     # 2. metadata
xxd challenge.X | head -20               # 3. peek header
xxd challenge.X | tail -20               # 4. peek footer (trailing data?)
binwalk challenge.X                      # 5. embedded files
binwalk -e challenge.X                   # 6. extract them
foremost challenge.X                     # 7. alt carver
strings -n 6 challenge.X                 # 8. ASCII
strings -e l -n 6 challenge.X            # 9. UTF-16 LE
strings -e b -n 6 challenge.X            # 10. UTF-16 BE
```

### 1.2 File-magic-byte cheat (when `file` lies)

| First bytes (hex)         | Format       |
|---------------------------|--------------|
| `89 50 4E 47`             | PNG          |
| `FF D8 FF`                | JPEG         |
| `47 49 46 38 (37|39) 61`  | GIF87a/89a   |
| `42 4D`                   | BMP          |
| `49 49 2A 00`             | TIFF (LE)    |
| `4D 4D 00 2A`             | TIFF (BE)    |
| `52 49 46 46 ... 57 41 56 45` | WAV       |
| `52 49 46 46 ... 41 56 49 20` | AVI       |
| `52 49 46 46 ... 57 45 42 50` | WebP      |
| `49 44 33`                | MP3 (ID3)    |
| `FF FB` / `FF F3` / `FF F2` | MP3 (raw)   |
| `66 4C 61 43`             | FLAC         |
| `4F 67 67 53`             | OGG          |
| `00 00 00 ?? 66 74 79 70` | MP4/M4A      |
| `25 50 44 46`             | PDF          |
| `50 4B 03 04`             | ZIP / DOCX / JAR |
| `52 61 72 21 1A 07`       | RAR          |
| `1F 8B`                   | gzip         |
| `42 5A 68`                | bzip2        |
| `FD 37 7A 58 5A 00`       | xz           |
| `37 7A BC AF 27 1C`       | 7z           |
| `7F 45 4C 46`             | ELF          |
| `4D 5A`                   | PE (Windows) |
| `D0 CF 11 E0 A1 B1 1A E1` | OLE (DOC/XLS old) |
| `42 4D 36`                | BMP (24-bit small) |

### 1.3 Look for two file headers (polyglot detection)

```bash
xxd file.png | grep -E "(89.50.4E.47|FF.D8|50.4B.03.04|25.50.44.46)"
```

If you see PNG header at offset 0 AND ZIP header (`50 4B 03 04`) later → polyglot. Extract.

### 1.4 Aperisolve.com (web-based auto)

Drop file into https://www.aperisolve.com — runs strings/exiftool/steghide/zsteg/outguess/binwalk/stegsolve plane-view simultaneously. **Fast first-pass** for any image.

### 1.5 stegoveritas (offline aperisolve)

```bash
pip install stegoveritas
stegoveritas challenge.png
```

Runs everything. Outputs to `./results/`.

---

## 2. Image steganography

### 2.1 PNG specifics

PNG = chunks. Each chunk: 4-byte length, 4-byte type, data, 4-byte CRC.

**Critical chunks:**
- `IHDR` — image dimensions + bit depth.
- `PLTE` — palette (for indexed images).
- `IDAT` — actual image data (zlib-compressed).
- `IEND` — end of file. Any data after IEND = stego.
- `tEXt` / `iTXt` / `zTXt` — text metadata (often contains flag).
- Unknown / non-standard chunks = stego smell.

#### Tools

```bash
pngcheck -v challenge.png            # verify chunks + CRCs
pngcheck -7 challenge.png            # print iTXt/tEXt
TweakPNG challenge.png               # GUI chunk editor (Windows)
zsteg -a challenge.png               # LSB across all channels + bit orders
zsteg -E "b1,bgr,lsb,xy" challenge.png # extract specific
```

#### LSB attack (zsteg)

`zsteg -a` tries every combination of (R/G/B/A/RGB/BGR/...) × (LSB/MSB) × (bit order) × (x/y/yx). 99% of LSB PNG stego is solved by one of these.

```bash
zsteg -a challenge.png
zsteg -a challenge.bmp                  # same tool works on BMP
zsteg -E b1,r,lsb,xy challenge.png      # explicit extraction
zsteg -E b1,rgb,lsb,xy challenge.png > out.bin   # binary out
```

#### PNG dimension trick

PNG image has IHDR claiming small height (e.g., 100×100) but file contains image data for 100×500. Cropped image hides 400 rows.

```python
import struct
with open('challenge.png','rb') as f: data = f.read()
# IHDR starts at offset 16
width, height = struct.unpack('>II', data[16:24])
print(f"declared: {width}x{height}")
# Fix: increase height, recompute CRC
import zlib
new_ihdr = data[8:16] + struct.pack('>II', width, 1500) + data[24:29]
crc = zlib.crc32(new_ihdr[4:])
fixed = data[:8] + new_ihdr + struct.pack('>I', crc) + data[29:]
open('fixed.png','wb').write(fixed)
```

Then open `fixed.png` — hidden rows revealed.

#### PNG IDAT manipulation

Hidden data appended inside IDAT chunks (between zlib stream end and chunk length). Read source via `pngcheck -v` for chunk-size anomalies.

#### Trailing data after IEND

```bash
binwalk -e challenge.png
# OR manually:
python3 -c "
import re
data = open('challenge.png','rb').read()
# IEND chunk pattern: 00 00 00 00 49 45 4E 44 ae 42 60 82
idx = data.find(b'IEND') + 8   # 4 bytes type + 4 bytes CRC
extra = data[idx:]
print(len(extra), 'bytes trailing')
open('trailing.bin','wb').write(extra)
"
```

#### PNG palette + LSB

Color-indexed PNG: palette + index map. Stego can hide bits in:
- Order of palette entries.
- Unused palette indices.
- Adjacent-similar-color swaps.

Check palette structure in `pngcheck -v`.

### 2.2 JPEG specifics

JPG = JFIF segments + DCT-compressed DCTs. Stego methods:

#### Tools

```bash
exiftool challenge.jpg                  # metadata FIRST
jpeginfo -c challenge.jpg               # verify
steghide info challenge.jpg             # show if steghide-protected
steghide extract -sf challenge.jpg -p "" # try empty pass
stegseek challenge.jpg /usr/share/wordlists/rockyou.txt # brute pass
outguess -r challenge.jpg output.txt   # outguess extract
jsteg reveal challenge.jpg output.txt  # jsteg extract
stegdetect challenge.jpg                # detect stegmethod (legacy)
```

#### steghide (most common JPG/WAV stego)

```bash
# Embed (for verification of how it works)
steghide embed -ef secret.txt -cf cover.jpg -p mypass

# Extract
steghide extract -sf challenge.jpg -p mypass

# Empty password (very common in easy CTF!)
steghide extract -sf challenge.jpg -p ""

# Brute force
stegseek challenge.jpg /usr/share/wordlists/rockyou.txt
stegseek challenge.jpg /usr/share/wordlists/rockyou.txt --xf out.txt
```

**stegseek is FAST** — millions of passwords/sec. Always try rockyou.

#### JPG trailing data

```bash
binwalk -e challenge.jpg
# Manual:
# JPG ends with FFD9. Anything after = appended.
python3 -c "
d = open('c.jpg','rb').read()
i = d.rindex(b'\xff\xd9') + 2
print(len(d) - i, 'trailing bytes')
open('trail.bin','wb').write(d[i:])
"
```

#### JPG DCT coefficient stego

F5, JSteg, OutGuess hide in DCT coefficients. Recovery:

```bash
outguess -r challenge.jpg output.txt          # OutGuess
jsteg reveal challenge.jpg output.txt          # JSteg
f5 -x challenge.jpg                            # F5
stegdetect -t jof challenge.jpg                # detect F5/jsteg/outguess
```

### 2.3 GIF specifics

- Multiple frames — flag may be split across them.
- Frame delay / disposal can carry data.
- Palette manipulation.

```bash
identify -format "%T " challenge.gif     # frame delays
convert challenge.gif frame_%d.png       # extract frames
# Inspect each frame
exiftool challenge.gif
```

### 2.4 BMP specifics

Raw pixels — LSB is trivial.

```bash
zsteg -a challenge.bmp                   # works on BMP too
```

BMP files often have padding bytes per row. Sometimes data hides there:

```python
# Width 3 RGB image = 9 bytes per row, but rows padded to multiple of 4.
# Padding = 3 bytes of free space per row.
```

### 2.5 Stegsolve (GUI image plane analyzer)

```bash
java -jar stegsolve.jar
```

- Open image.
- Cycle through bit planes (Red 0, Red 1, ..., Alpha 7).
- Hidden text often visible in plane 0 / 1 of one channel.
- "Stereogram solver" for 3D-stego.
- "Combine" two images: XOR / AND / OR / SUB / ADD.

Use cases:
- LSB stego with visible message in plane 0.
- Two images that XOR to flag.
- Image inside image (subtract original).

### 2.6 LSB extraction (manual Python)

```python
from PIL import Image
img = Image.open('challenge.png')
pixels = list(img.getdata())
bits = ''
for px in pixels:
    for c in px[:3]:                 # R, G, B
        bits += str(c & 1)            # LSB
# To bytes
chars = []
for i in range(0, len(bits)-7, 8):
    byte = int(bits[i:i+8], 2)
    chars.append(byte)
    if byte == 0: break              # stop at NULL
print(bytes(chars).decode(errors='ignore'))
```

Variants: extract from one channel only, MSB instead of LSB, bit order LSB-first vs MSB-first, x/y vs y/x order.

### 2.7 EXIF metadata stego

```bash
exiftool challenge.jpg
exiftool -a -u -g1 challenge.jpg         # all tags, unknown tags, grouped
exiftool -b -ThumbnailImage challenge.jpg > thumb.jpg    # extract thumbnail
exiftool -overwrite_original -all= challenge.jpg          # strip metadata (don't use on challenge!)
```

Common hiding spots:
- `UserComment` field
- `Artist`, `Copyright`, `Description`
- `MakerNote` (raw binary)
- `Thumbnail` (smaller image, may have its own stego!)
- Custom XMP tags

### 2.8 Image inside image (thumbnail trick)

EXIF thumbnail can be a *different* image than the main one. Extract:

```bash
exiftool -b -ThumbnailImage challenge.jpg > thumb.jpg
file thumb.jpg
# May be the flag image
```

### 2.9 QR codes / barcodes in image

```bash
zbarimg challenge.png                    # decode QR / Code39 / EAN
```

Hidden QR: too small / inverted colors / partially obscured. Use stegsolve to find the right plane that makes it visible.

### 2.10 PNG/JPG cropping + dimension restore

```python
# PNG IHDR is at offset 16, 8 bytes (width, height)
import struct, zlib
d = bytearray(open('challenge.png','rb').read())
w, h = struct.unpack('>II', d[16:24])
print(f"current: {w}x{h}")
d[16:20] = struct.pack('>I', w * 2)      # double width
# Recompute IHDR CRC
ihdr_data = bytes(d[12:29])              # type + data
crc = zlib.crc32(ihdr_data[:17])
d[29:33] = struct.pack('>I', crc)
open('out.png','wb').write(d)
```

### 2.11 Specific PNG tools

```bash
pngcheck -7v challenge.png               # full chunk dump
TweakPNG.exe challenge.png               # Windows GUI
pngsplit challenge.png                   # split into chunks
oxipng challenge.png                     # optimizer reveals embedded
```

---

## 3. Audio steganography

### 3.1 First-pass

```bash
file challenge.wav
exiftool challenge.wav
binwalk -e challenge.wav
strings -n 6 challenge.wav | head
audacity challenge.wav                  # OPEN IN GUI
```

### 3.2 Spectrogram (the #1 audio trick) ⭐⭐⭐

Open in Audacity (`Ctrl+1` linear, `Ctrl+2` log, then change to spectrogram view) or Sonic Visualiser.

Visible patterns in spectrogram:
- Text written as frequencies (e.g., letters spelled as horizontal bars).
- QR code shape.
- Image hidden in frequency domain.

```bash
sox challenge.wav -n spectrogram -o spectrogram.png       # auto
sox challenge.wav -n spectrogram -x 1500 -y 1024 -o spec.png  # high-res
```

**Sonic Visualiser** (`sonic-visualiser`) is the gold standard — better spectrogram colormap, layered view, and pitch detection.

### 3.3 LSB in WAV

WAV PCM = raw signed-integer samples. LSB of each sample carries 1 bit.

```bash
# Tools
stegolsb wavsteglsb -i challenge.wav -o out.bin -r
# or pure Python:
```

```python
import wave
w = wave.open('challenge.wav','rb')
frames = w.readframes(w.getnframes())
bits = ''
for i, b in enumerate(frames):
    bits += str(b & 1)
chars = []
for i in range(0, len(bits)-7, 8):
    chars.append(int(bits[i:i+8], 2))
print(bytes(chars).decode(errors='ignore'))
```

### 3.4 DTMF (phone dial tones)

If audio sounds like a phone dialing — DTMF tones encoding digits.

```bash
multimon-ng -a DTMF challenge.wav
# Or in Audacity → analyze each tone pair
```

### 3.5 Morse code via tones

Audible beeps in audio = Morse.

```bash
# Visual: open in Audacity → see short/long pulses
multimon-ng -a MORSE_CW challenge.wav    # may work
# Or transcribe manually + decode at https://morsecode.world/
```

### 3.6 SSTV (Slow-Scan TV) — image-over-audio

Audio sounds like a fax / R2D2. It's an image encoded as audio.

```bash
qsstv          # GUI SSTV decoder
# Pipe audio playback into qsstv via PulseAudio loopback
# OR
gnuradio + SSTV blocks
# Easier: rx-sstv (Windows)
```

### 3.7 Reverse audio

```bash
sox challenge.wav reversed.wav reverse
# Listen — sometimes flag is whispered backward
```

### 3.8 Speed up / slow down

```bash
sox in.wav out.wav speed 2.0             # 2x faster
sox in.wav out.wav speed 0.5             # half speed
sox in.wav out.wav tempo 2.0             # change tempo without pitch
```

Often the "audio looks empty" challenge becomes audible at 10× speed.

### 3.9 Hidden left/right channel

Each ear may have different content.

```bash
sox stereo.wav left.wav remix 1          # extract left
sox stereo.wav right.wav remix 2         # extract right
# OR
ffmpeg -i in.wav -map_channel 0.0.0 left.wav
ffmpeg -i in.wav -map_channel 0.0.1 right.wav
```

Listen to each. Look at their spectrograms separately.

### 3.10 L-R subtraction

```bash
sox stereo.wav diff.wav remix 1,-2     # L - R
# Anything that's the same in both channels cancels; difference remains
```

### 3.11 Audacity tricks

- View → Spectrogram → adjust frequency range.
- Effect → Reverse.
- Effect → Change Speed.
- Effect → Phaser (sometimes hidden patterns).
- Analyze → Plot Spectrum.
- Tracks → Channel split.

### 3.12 DeepSound (audio with password)

Common CTF tool. Hides files in audio with passphrase.

```bash
# DeepSound is GUI Windows; no native Linux. Use Wine.
# Detection: check for "DSCF" magic in audio data
# Brute-force: stegseek-style with DeepSound's algo (limited tools)
```

### 3.13 MP3stego

Hides files in MP3 with passphrase.

```bash
mp3stego_decode -X -P password challenge.mp3
# Output: challenge.mp3.txt
```

### 3.14 Pixelated spectrogram (visual stego)

Some challenges put a literal image in the spectrogram. Use `inverse-spectrogram` to round-trip:

```python
import numpy as np
from PIL import Image
import scipy.io.wavfile

# Reverse: load PNG → make WAV whose spectrogram = PNG
img = np.array(Image.open('flag.png').convert('L'))
# Use ISTFT...
```

Reverse direction (audio → image): export Audacity spectrogram as PNG.

---

## 4. Video steganography

### 4.1 First-pass

```bash
file challenge.mp4
exiftool challenge.mp4
ffprobe -v error -show_streams challenge.mp4
binwalk -e challenge.mp4
```

### 4.2 Audio track

```bash
ffmpeg -i challenge.mp4 -vn -acodec copy audio.aac
ffmpeg -i challenge.mp4 audio.wav        # convert to wav for spec analysis
# Then do all audio stego on audio.wav
```

### 4.3 Frame extraction

```bash
ffmpeg -i challenge.mp4 -vf fps=1 frames/frame_%04d.png      # 1 fps
ffmpeg -i challenge.mp4 frames/frame_%05d.png                # every frame
ffmpeg -i challenge.mp4 -vf "select=eq(n\,42)" -vframes 1 f42.png  # specific frame
```

Look at frames manually or scripted:
- Compare consecutive frames (diff).
- Flag in a single frame.
- Flag spread across frames (read top-left pixel of each frame).

### 4.4 Subtitles / metadata

```bash
ffmpeg -i in.mp4 subs.srt                # extract subtitles
mkvextract attachments in.mkv 1:thumb    # MKV embedded files
```

### 4.5 Steganography in frames

LSB on extracted frames — same as image stego.

### 4.6 Frame-rate / timing patterns

PTS values in MP4 can carry data. Inspect via:

```bash
ffprobe -show_packets in.mp4 | grep pts
```

---

## 5. Text steganography ⭐⭐⭐

The flag text or message may look harmless but hide bits.

### 5.1 Zero-width characters

Common ZW chars: ZWSP (U+200B), ZWNJ (U+200C), ZWJ (U+200D), WJ (U+2060), BOM (U+FEFF), invisible separators.

```bash
# Detect
cat challenge.txt | hexdump -C | grep -i "e2 80 8b\|e2 80 8c\|e2 80 8d"
# Or:
python3 -c "
import re
t = open('challenge.txt').read()
zws = re.findall(r'[​‌‍⁠﻿]', t)
print(len(zws), 'zero-width chars')
print([hex(ord(c)) for c in zws[:50]])
"
```

Decode (common encodings):
- ZWSP=0, ZWNJ=1 (binary).
- Or ZWSP=00, ZWNJ=01, ZWJ=10, WJ=11 (base-4).

Tools:
- https://www.diffchecker.com/ (paste — invisible chars sometimes show)
- https://330k.github.io/misc_tools/unicode_steganography.html
- `stegcloak` (Node)

### 5.2 Whitespace stego (snow / stegsnow)

`SNOW` hides data in trailing spaces and tabs.

```bash
stegsnow -C challenge.txt                # decode (no passphrase)
stegsnow -p PASSWORD -C challenge.txt    # decode with passphrase
```

Detect:
```bash
cat -A challenge.txt | head              # shows trailing $ and tabs as ^I
```

### 5.3 Capitalization stego

Sentence's capital letters spell the flag:

```
This Hidden Imagery Sometimes Foils Lazy Audits Guarantees.
↓ initials = THISFLAG
```

Or LOWER vs upper as 0/1 binary.

### 5.4 First/last letter of each word

```python
text = open('passage.txt').read()
words = text.split()
print(''.join(w[0] for w in words))      # first letters
print(''.join(w[-1] for w in words))     # last letters
```

### 5.5 Punctuation / spacing patterns

- Single vs double space = 0/1 binary.
- Comma vs period in alternating sentences.
- Newline count between paragraphs.

### 5.6 Unicode confusables / homoglyphs

Latin "а" (Cyrillic U+0430) looks like Latin "a" (U+0061). Mark certain chars to encode bits.

```python
# Detect non-ASCII letters that look like ASCII
import unicodedata
for ch in open('challenge.txt').read():
    if ord(ch) > 127:
        print(hex(ord(ch)), unicodedata.name(ch, ''))
```

### 5.7 Markdown / source-comment stego

Hidden in:
- HTML comments `<!-- -->`.
- CSS unused properties.
- JS comments / unused vars.
- Markdown link titles `[text](url "TITLE")`.

```bash
grep -E "<!--|//|#" file.html
```

### 5.8 Font-style stego

Bold/italic/underline alternating = bits.

Word doc: extract style runs. `unzip docx; cat word/document.xml` — read `<w:r>` runs.

### 5.9 PDF stego

```bash
pdfinfo challenge.pdf                    # metadata
pdfimages -all challenge.pdf images/     # extract images
pdftotext challenge.pdf out.txt          # text
qpdf --qdf --object-streams=disable challenge.pdf decoded.pdf  # decode streams
mutool extract challenge.pdf             # extract embedded files
```

Hiding spots in PDF:
- Embedded files (attachments).
- Hidden layers / optional content groups.
- White-on-white text (extract via pdftotext).
- Off-page text.
- JavaScript actions.
- Custom objects.
- Image streams.

### 5.10 Office documents (DOCX/XLSX/PPTX)

These are ZIP files.

```bash
unzip challenge.docx -d docx_extracted/
# Look at /word/document.xml, /word/embeddings/, /word/media/
# Hidden text often in custom XML parts:
cat docx_extracted/customXml/item1.xml
```

---

## 6. Archive steganography

### 6.1 ZIP

```bash
unzip -l challenge.zip                   # list (look for sizes/CRCs)
zipinfo -v challenge.zip                 # verbose
unzip -p challenge.zip                   # to stdout
```

Hiding spots:
- ZIP comment (in central directory).
- File comments (per-entry).
- Extra data fields.
- Trailing data after central directory.

```bash
# Extract ZIP comment
python3 -c "
import zipfile
z = zipfile.ZipFile('challenge.zip')
print(z.comment.decode(errors='ignore'))
for info in z.infolist():
    print(info.filename, '->', info.comment)
"
```

### 6.2 Password-protected ZIP

```bash
fcrackzip -u -D -p /usr/share/wordlists/rockyou.txt challenge.zip
john --format=zip challenge.zip          # extract hash for hashcat
zip2john challenge.zip > hash.txt
hashcat -m 13600 hash.txt rockyou.txt    # ZIP standard
hashcat -m 17200 hash.txt rockyou.txt    # ZIP compressed
hashcat -m 17220 hash.txt rockyou.txt    # ZIP-2 mixed
hashcat -m 17225 hash.txt rockyou.txt    # ZIP-2 compressed
hashcat -m 17230 hash.txt rockyou.txt    # ZIP-2 store
```

### 6.3 Known-plaintext ZIP attack (pkcrack / bkcrack)

If you have **one known file** inside the encrypted ZIP (matching by name + content), full key recovery:

```bash
bkcrack -C challenge.zip -c knownfile.txt -p known_plaintext.txt
```

### 6.4 ZIP polyglot

ZIP central directory at end of file → ZIP can be appended to ANY file (JPG, PNG, PDF). The combined file is both.

Detection:
```bash
binwalk challenge.png                    # finds embedded ZIP
unzip challenge.png -d zip_content/      # works directly
```

### 6.5 ZIP hidden second file

Some ZIPs contain hidden files at offsets the central directory doesn't reference. Scan raw bytes for `PK\x03\x04` magics:

```bash
grep -obaP "PK\x03\x04" challenge.zip
```

### 6.6 RAR / 7z

```bash
unrar l challenge.rar
unrar x challenge.rar
7z l challenge.7z
7z x challenge.7z
john --format=rar challenge.rar
rar2john challenge.rar > h.txt
hashcat -m 13000 h.txt rockyou.txt       # RAR 5
hashcat -m 12500 h.txt rockyou.txt       # RAR 3-hp
hashcat -m 11600 h.txt rockyou.txt       # 7z
```

---

## 7. Tools — complete cheat

| Tool                  | Use                                                          |
|-----------------------|--------------------------------------------------------------|
| `file`                | True file type from magic bytes                              |
| `exiftool`            | Metadata for ANY format (images, PDFs, DOCX, etc.)            |
| `binwalk`             | Embedded files / signature scan / extraction (`-e`)           |
| `binwalk -Me`         | Recursive extraction                                          |
| `foremost`            | File carving                                                  |
| `strings -n 8`        | ASCII (length ≥ 8)                                            |
| `strings -e l/b`      | UTF-16 LE / BE                                                |
| `xxd` / `hexdump -C`  | Manual hex inspection                                         |
| `zsteg -a`            | PNG / BMP LSB sweep                                           |
| `zsteg -E spec file`  | Extract specific bit-plane                                    |
| `stegsolve.jar`       | GUI image plane / channel analyzer                            |
| `steghide`            | JPG/WAV/BMP/AU stego with passphrase                          |
| `stegseek`            | Fast steghide passphrase brute (millions/sec)                |
| `outguess`            | JPG DCT stego                                                 |
| `jsteg`               | JPG DCT stego                                                 |
| `openstego`           | GUI image stego                                               |
| `stegoveritas`        | Multi-tool wrapper (Python)                                   |
| `aperisolve.com`      | Web-based all-in-one                                          |
| `stegonline`          | https://stegonline.georgeom.net/ — interactive browser tool   |
| `pngcheck -v`         | PNG chunk integrity                                           |
| `TweakPNG`            | PNG chunk editor                                              |
| `jpeginfo`            | JPG integrity                                                 |
| `gifsicle`            | GIF manipulation                                              |
| `qsstv` / `rx-sstv`   | SSTV audio decode                                             |
| `multimon-ng`         | DTMF / POCSAG / morse                                         |
| `audacity`            | Audio (spectrogram, reverse, speed)                          |
| `sonic-visualiser`    | Better spectrogram                                            |
| `sox`                 | Audio CLI swiss-knife                                         |
| `ffmpeg` / `ffprobe`  | Video extract / inspect                                       |
| `mp3stego_decode`     | MP3 stego                                                     |
| `deepsound`           | Audio stego (Windows / Wine)                                  |
| `stegcloak`           | Zero-width text stego                                         |
| `stegsnow`            | Whitespace text stego                                         |
| `pdfimages`           | PDF embedded images                                           |
| `pdfinfo` / `pdftotext` | PDF utilities                                               |
| `qpdf`                | PDF stream decoder                                            |
| `mutool extract`      | PDF / EPUB extract                                            |
| `fcrackzip`           | ZIP password crack                                            |
| `john` / `zip2john`   | ZIP / RAR / PDF hash extraction                              |
| `hashcat`             | GPU password crack                                            |
| `bkcrack`             | ZIP known-plaintext attack                                    |
| `unrar` / `7z`        | RAR / 7z extraction                                           |
| `zbarimg`             | QR / barcode decoder                                          |
| `zbar-tools`          | More barcode formats                                          |
| `lsb-steganography`   | Generic LSB Python                                            |
| `stego-toolkit`       | Docker bundle of all tools                                    |
| `CyberChef`           | Recipe-based encoder/decoder (https://gchq.github.io/CyberChef/) |
| `dcode.fr`            | Online cipher detection / decode                              |

### 7.1 The "throw everything at it" Docker

```bash
docker run -it --rm -v $(pwd):/data dominicbreuker/stego-toolkit
# Then inside:
stego-toolkit/identify.sh /data/challenge.png
```

Contains zsteg/steghide/stegseek/outguess/all tools above.

---

## 8. Decoder chains (multi-stage)

Hard CTF stego = nested encoding. Common chains:

```
Image → LSB extract → base64 decode → XOR with key → flag
PNG → trailing ZIP → ZIP contains audio → spectrogram → morse → flag
WAV → LSB → hex → reverse → ROT13 → flag
PDF → embedded file → password=EXIF camera model → ZIP → flag
```

### 8.1 Auto-detect encoding

```bash
# Throw at CyberChef "Magic" recipe
# Or CLI:
python3 -c "
import base64, codecs, binascii
data = open('out.bin','rb').read()
# Try common decodes:
for name, fn in [
    ('b64', base64.b64decode),
    ('b32', base64.b32decode),
    ('hex', bytes.fromhex),
    ('b85', base64.b85decode),
    ('rot13', lambda x: codecs.decode(x.decode(),'rot13').encode()),
]:
    try:
        out = fn(data)
        if all(0x20<=b<=0x7e or b in (10,13,9) for b in out[:50]):
            print(f'{name}:', out[:200])
    except: pass
"
```

### 8.2 XOR with known plaintext

If you know the flag starts with `flag{` or `HTB{`:

```python
known = b'flag{'
ct = open('cipher.bin','rb').read()
key = bytes(c ^ k for c, k in zip(ct, known))
print('key prefix:', key)
# Use crib-dragging tool:
```

```bash
# cribdrag
python3 cribdrag.py cipher.bin "flag{"
```

### 8.3 Cipher-detect

dcode.fr has "Cipher Identifier" → paste ciphertext → tries Caesar/Vigenère/substitution/Atbash/Bacon/etc.

CyberChef → Magic recipe → auto-detect.

### 8.4 Multi-base brute

```bash
# Try every base:
python3 -c "
import base64
data = b'PASTE_HERE'
for fn in [base64.b64decode, base64.b32decode, base64.b16decode, base64.b85decode]:
    try: print(fn.__name__, fn(data))
    except: pass
"
```

---

## 9. Recent hard-CTF stego archetypes (2023–2026)

What "hard stego" actually looks like in modern PicoCTF / HackTheBox / TryHackMe / NahamCon / DiceCTF / DEF CON Quals / SekaiCTF:

1. **PNG with appended ZIP** containing the flag — `binwalk -e` solves.
2. **PNG dimension trick** — IHDR claims 100×100 but image data fills 100×500. Increase height.
3. **zsteg LSB on PNG / BMP** — `zsteg -a` finds it.
4. **stegsolve plane 0 of red channel** reveals hidden text.
5. **steghide on JPG with empty passphrase** — try `-p ""` first.
6. **steghide with passphrase = EXIF camera model** — extract metadata for the password.
7. **stegseek brute** against rockyou — solves any weak-password steghide.
8. **Spectrogram of WAV reveals flag text written as frequencies**.
9. **DTMF tones in audio** — `multimon-ng -a DTMF`.
10. **SSTV image-in-audio** — qsstv decodes.
11. **Morse via audible beeps** — listen / multimon-ng / visual in Audacity.
12. **Reverse audio** reveals whispered flag.
13. **LSB in WAV samples** — custom Python LSB extractor.
14. **Stereo channel difference** (L-R) reveals hidden audio.
15. **PDF with white-on-white text** — `pdftotext` extracts.
16. **PDF embedded file attachment** — `mutool extract`.
17. **DOCX with custom XML hidden field** — `unzip; cat customXml/item1.xml`.
18. **ZIP password = known plaintext attack** via bkcrack.
19. **Zero-width chars in Discord/Twitter post** — `stegcloak` decodes.
20. **stegsnow whitespace** — `stegsnow -C`.
21. **Capitalization spells flag** — first letters of words.
22. **Image inside EXIF thumbnail** — `exiftool -b -ThumbnailImage`.
23. **PNG with malformed tEXt chunk** containing base64.
24. **JPG with outguess hidden file** — `outguess -r`.
25. **Multi-stage**: image LSB → base64 → XOR with EXIF artist field → flag.
26. **QR code in spectrogram of audio**.
27. **Polyglot file**: same bytes are valid PNG + ZIP + PDF.
28. **Video with flag in 1 specific frame** of 10,000 — diff consecutive frames.
29. **Subtitle stream contains hidden Morse**.
30. **Audacity speed-up 8× makes silent audio audible**.
31. **MP3stego with weak passphrase** — small wordlist solves.
32. **DeepSound audio stego** — file extracted with known/empty password.
33. **PNG IDAT chunks contain embedded JPEG** — extract bytes between IDAT and IDAT.
34. **Animated PNG (APNG) with one differing frame**.
35. **Tampered chess game (PGN) where moves encode binary**.
36. **HEIC / WebP with similar tricks as PNG**.

---

## 10. Decision tree (top-down per challenge)

```
1. file challenge.X → confirm real format
   ↓
2. exiftool challenge.X → grep for flag / suspicious fields
   ↓
3. xxd challenge.X | head; xxd challenge.X | tail
   → Two file magics? trailing data? noisy header?
   ↓
4. binwalk -e challenge.X
   → Embedded files? recurse with binwalk -Me on extracted
   ↓
5. strings -n 8 challenge.X | grep -i "flag\|HTB\|picoCTF\|CTF{"
   ↓
6. PNG/BMP? → zsteg -a → stegsolve
   JPG?     → steghide info → steghide extract -p "" → stegseek rockyou
              outguess -r → jsteg reveal
   GIF?     → frame-by-frame inspect
   WAV/MP3? → audacity spectrogram → reverse → speed → LSB Python
              multimon-ng DTMF / MORSE → qsstv SSTV
   MP4?     → ffmpeg extract frames + audio → recurse
   PDF?     → pdfinfo → pdftotext → pdfimages → mutool extract
   DOCX?    → unzip → inspect customXml/
   ZIP?     → unzip → fcrackzip → bkcrack known-plaintext → zip2john + hashcat
   TXT?     → check for zero-width chars → stegsnow → capitalization patterns
   ↓
7. Got raw bytes from any of above? → look for base64/hex/XOR/cipher → chain
   ↓
8. Still nothing? → try aperisolve.com / stegoveritas (throw everything)
   ↓
9. Re-read challenge description for hints:
   - "Look closer" → LSB / spectrogram
   - "Loud" / "noisy" → audio
   - "What you see" → image plane
   - "Layers" → PDF / stegsolve combine
   - "Cooked" → CyberChef
```

---

## 11. Defense → bypass quick map

| Defense                                            | Bypass                                                |
|----------------------------------------------------|-------------------------------------------------------|
| Visible image looks normal                         | LSB / EXIF / appended / dimension trick                |
| `file` shows benign type                            | Check trailing data; binwalk; check actual magic       |
| `strings` finds nothing                             | UTF-16 (`strings -e l/b`); compressed; encrypted       |
| ZIP password-protected                              | `fcrackzip`, `bkcrack` known-plain, `john + hashcat`   |
| Steghide non-empty passphrase                       | `stegseek` rockyou; EXIF clues; challenge desc clue    |
| Plain `pdftotext` empty                             | `pdfimages`, `mutool extract`, white-text override     |
| Audio sounds silent                                 | Speed up 10×; spectrogram; high-frequency analysis     |
| Audio sounds harsh / static                         | SSTV / spectrogram image / reverse / frequency shift   |
| Visible text looks fine                             | Zero-width chars; capitalization; first letters; snow  |
| Multiple layers blocked by one tool                 | Cycle through stegsolve plane views                    |
| LSB scan empty                                       | Try other channels, MSB, bit order, RGB→BGR swap       |

---

## 12. Payload library — extraction scripts

### 12.1 PNG LSB across all channel / bit / order combos

```bash
zsteg -a challenge.png
zsteg -a -v challenge.png                # verbose with hex
```

### 12.2 Manual LSB extractor (any image)

```python
from PIL import Image
img = Image.open('c.png').convert('RGB')
data = list(img.getdata())
for channel in (0,1,2):
    bits = ''.join(str(p[channel] & 1) for p in data)
    raw = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits)-7, 8))
    if raw[:5].isalpha() or b'flag' in raw[:200].lower():
        print(f'ch={channel}:', raw[:200])
```

### 12.3 LSB extractor (Y-first / bit reversed)

```python
from PIL import Image, ImageOps
img = Image.open('c.png').convert('RGB')
W, H = img.size
for order in ['xy', 'yx']:
    for channel in 'rgb':
        ch = 'RGB'.index(channel.upper())
        if order == 'xy':
            pixels = [img.getpixel((x,y))[ch] for y in range(H) for x in range(W)]
        else:
            pixels = [img.getpixel((x,y))[ch] for x in range(W) for y in range(H)]
        for invert in (False, True):
            for bit_order in ('msb', 'lsb'):
                bits = ''.join(str((p ^ (0xff if invert else 0)) & 1) for p in pixels)
                if bit_order == 'msb':
                    bits = bits[::-1]
                raw = bytes(int(bits[i:i+8], 2) for i in range(0, min(len(bits), 8000), 8))
                if b'flag' in raw.lower() or raw[:4] in (b'\x89PNG', b'%PDF', b'PK\x03\x04', b'\xff\xd8\xff'):
                    print(f'order={order} ch={channel} inv={invert} bits={bit_order}: hit!')
                    open(f'extract_{order}_{channel}_{invert}_{bit_order}.bin','wb').write(raw)
```

### 12.4 WAV LSB

```python
import wave
w = wave.open('c.wav','rb')
n = w.getnframes()
frames = w.readframes(n)
sw = w.getsampwidth()             # bytes per sample
samples = []
for i in range(0, len(frames), sw):
    samples.append(int.from_bytes(frames[i:i+sw], 'little', signed=True))
bits = ''.join(str(s & 1) for s in samples)
raw = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits)-7, 8))
print(raw[:500])
```

### 12.5 PNG trailing data extractor

```python
data = open('c.png','rb').read()
idx = data.find(b'IEND') + 8
trailing = data[idx:]
if trailing:
    print(f'{len(trailing)} bytes after IEND')
    open('trailing.bin','wb').write(trailing)
```

### 12.6 JPG trailing data extractor

```python
data = open('c.jpg','rb').read()
idx = data.rindex(b'\xff\xd9') + 2
trailing = data[idx:]
if trailing:
    open('trailing.bin','wb').write(trailing)
```

### 12.7 PNG dimension fix

```python
import struct, zlib
d = bytearray(open('c.png','rb').read())
w, h = struct.unpack('>II', d[16:24])
print(f'declared {w}x{h}')
# Try doubling height
new_h = h * 4
d[20:24] = struct.pack('>I', new_h)
crc = zlib.crc32(d[12:29])
d[29:33] = struct.pack('>I', crc)
open('fixed.png','wb').write(d)
```

### 12.8 Zero-width char decoder

```python
text = open('c.txt', encoding='utf-8').read()
mapping = {'​':'0', '‌':'1'}
bits = ''.join(mapping.get(c,'') for c in text)
raw = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits)-7, 8))
print(raw)
```

### 12.9 Steghide brute one-liner

```bash
stegseek challenge.jpg /usr/share/wordlists/rockyou.txt
# Output to ./challenge.jpg.out
```

### 12.10 ZIP known-plaintext

```bash
# If you have known_file.txt that was in the encrypted ZIP:
zip known.zip known_file.txt              # create a plain ZIP of just it
bkcrack -C challenge.zip -c known_file.txt -P known.zip -p known_file.txt
# Recovers keys → decrypt all
bkcrack -C challenge.zip -k <KEYS> -d decrypted/
```

### 12.11 XOR brute (single-byte key)

```python
ct = open('cipher.bin','rb').read()
for k in range(256):
    pt = bytes(b ^ k for b in ct)
    if b'flag' in pt.lower() or b'CTF{' in pt:
        print(hex(k), pt[:200])
```

### 12.12 Audio spectrogram

```bash
sox c.wav -n spectrogram -x 2400 -y 1024 -z 100 -o spec.png
# Or
ffmpeg -i c.wav -lavfi showspectrumpic=s=2400x1024 spec.png
```

### 12.13 Reverse audio

```bash
sox in.wav out.wav reverse
ffmpeg -i in.wav -af areverse out.wav
```

### 12.14 Speed up audio

```bash
sox in.wav out.wav speed 10.0
ffmpeg -i in.wav -filter:a "atempo=2.0,atempo=2.0,atempo=2.0" out.wav  # 8×
```

### 12.15 Stereo split

```bash
ffmpeg -i in.wav -map_channel 0.0.0 left.wav -map_channel 0.0.1 right.wav
sox in.wav -n stat                       # show stats per channel
```

### 12.16 Video frame extraction

```bash
ffmpeg -i in.mp4 frames/%05d.png
# Then for each: diff consecutive, search for flag
mkdir frames && ffmpeg -i in.mp4 frames/f_%05d.png
for f in frames/*.png; do strings -n 6 "$f" | grep -i flag && echo "FOUND $f"; done
```

### 12.17 DOCX text extraction

```bash
unzip -p challenge.docx word/document.xml | grep -oP '(?<=<w:t[^>]*>)[^<]+' | tr -d '\n'
```

### 12.18 PDF embedded files

```bash
mutool extract challenge.pdf
ls -la
# Or
pdfdetach -list challenge.pdf
pdfdetach -saveall challenge.pdf
```

### 12.19 QR code from image

```bash
zbarimg --raw challenge.png
# Or use online: https://zxing.org/w/decode
```

### 12.20 CyberChef recipes (most common chains)

- **Magic** (auto-detect)
- **From Base64** → **From Hex** → **XOR with key**
- **From Decimal** → **From Binary**
- **Caesar Cipher** (try shifts 1-25)
- **Vigenère Cipher Decoder**
- **From Base32** → **Reverse**

---

## 13. Pre-attack recon checklist (every challenge)

1. **Read the challenge description** — it always contains a hint. "Listen carefully" = audio. "Look closely" = pixel-level. "Hidden in plain sight" = LSB. "Multiple layers" = stegsolve / multi-stage.
2. **`file challenge.X`** to confirm real format vs claimed extension.
3. **`exiftool challenge.X`** — extract everything; note any non-default values.
4. **`xxd | head -20`** and **`xxd | tail -20`** — peek for two magics / trailing data.
5. **`binwalk -e challenge.X`** — extract embedded.
6. **`strings -n 8`** + try `-e l` and `-e b` for UTF-16.
7. **For images**: zsteg → stegsolve → steghide → stegseek.
8. **For audio**: spectrogram in Audacity AND Sonic Visualiser → reverse → speed × 10.
9. **For text**: hex dump for zero-width → stegsnow → first letters → capitalization.
10. **Multi-stage chain awareness**: if output is base64/hex/binary, decode and repeat the analysis on the decoded result.
11. **Time-box each tool** to 2 min. If nothing in 5 tools (10 min), escalate to stegoveritas / aperisolve.
12. **Note file SIZE vs typical** — oversize file often = embedded data.
13. **Save every intermediate** (`extract_v1.bin`, `extract_v2.bin`) so you can chain.

---

## 14. One-tool throw — `stegoveritas`

When you're stuck or new to the challenge:

```bash
pip install stegoveritas
stegoveritas challenge.png
ls results/
```

Runs every tool listed in §7. Outputs to `results/` directory. Solves 80% of CTF stego challenges by sheer brute force.

---

## 15. Common gotchas & one-liners

- **Always use `file`, never trust the extension**. The challenge may be a PNG renamed to `.jpg`.
- **Run `binwalk -e` first** — it solves anything with appended/embedded data.
- **`steghide -p ""` (empty password)** is the #1 forgotten try.
- **`stegseek` with rockyou solves "hard" steghide** in seconds. Don't run a 30-minute brute when 30 seconds works.
- **`zsteg -a` is your PNG/BMP one-liner** — exhaustive scan of every bit-plane / channel / order.
- **Sonic Visualiser >> Audacity for spectrograms** — better color, layer support, pitch tracking.
- **For SSTV**: download the audio, pipe to `qsstv` via PulseAudio loopback, or simply play it loud near your phone running `Robot36` app.
- **Multi-base brute is fast** — try base64, base32, base16, base85, base58, base91. Each takes <1ms.
- **XOR with 1-byte key** is brute-forceable in 256 tries → always do it.
- **XOR with multi-byte key** + known plaintext → `cribdrag.py` or `cribdrag` web tool.
- **Image diff**: when two images appear identical, diff them. `compare -metric AE a.png b.png /dev/null` then `compare a.png b.png diff.png`.
- **GIF frames**: `convert challenge.gif frame_%d.png` then inspect each.
- **`exiftool -a -u -g1`** dumps **all** including unknown tags. Critical.
- **PNG thumbnails embedded in EXIF** can be entirely different images. `exiftool -b -ThumbnailImage`.
- **ZIP comment** is rarely checked — extract via Python `zipfile.ZipFile().comment`.
- **DOCX = ZIP** — `unzip` and look at all internal files.
- **PDF white-on-white text** extracts via `pdftotext`.
- **PDF JavaScript** can be self-modifying — extract via `pdfjs-tools`.
- **MP3 hidden frames** (mp3stego) — `mp3stego_decode -X -P pass file.mp3`.
- **DeepSound files** have a `DSCF` signature in audio data — grep for it.
- **Sonic-visualiser layering**: load main + reference; difference reveals hidden.
- **Audacity Plot Spectrum** (Analyze menu): peaks at unusual frequencies = encoded data.
- **For SSTV / Morse / DTMF**: visit https://websdr.org and play challenge audio into mic loopback to use online decoders.
- **DCT-domain JPG stego** (F5/JSteg/OutGuess) won't show in `strings` or `binwalk`. Use the specific tool.
- **Zero-width chars survive copy-paste** — paste suspect text into a hex editor.
- **A spectrogram with a QR code shape** = scan it visually with phone camera.
- **Image LSB sometimes hides a smaller image** — view the extracted bytes as image (interpret as PNG/BMP).
- **`stegoveritas` Docker** is `dominicbreuker/stego-toolkit` — contains everything.
- **CyberChef "Magic" recipe** detects most encodings automatically.
- **For PDF**: `qpdf --qdf --object-streams=disable in.pdf out.pdf` decodes streams to plaintext.
- **The wordlist that solves 90% of CTF passphrase stego is rockyou.txt** — keep it handy.
- **Stego inside ZIP comment that's password-protected** — strip the encryption first via known-plaintext attack.
- **Polyglot files** (PNG+ZIP, PDF+JPG): same byte string is two formats — both work.
- **Common multi-stage**: image LSB → base64 → hex → reverse → ROT13 → flag. Always try chains.
- **Hex dump first 16 lines + last 16 lines** — fastest sanity check for any container.
- **For video**: extract audio AND key frames — each may have its own stego.
- **Audio with both channels identical** = no stereo info; treat as mono. Audio with subtle differences L vs R = check (L-R).
- **Watch the file size**. A "small icon" that's 5MB has 5MB of hidden data somewhere.
- **Re-export images** (e.g., open PNG in GIMP and save) often destroys stego. Work on the original.
- **Save intermediate raw bytes** — if you're not sure, dump and try interpreting as image / audio / text / archive.
- **`strings -n 5`** is too noisy; **`-n 8` or `-n 10`** filters typical false positives.
- **CTF flag formats**: `flag{...}`, `HTB{...}`, `picoCTF{...}`, `THM{...}`, `FLAG-...`, `CTF{...}`. Grep for all.
- **When using zsteg, the most-found combos are**: `b1,rgb,lsb,xy`, `b1,bgr,lsb,xy`, `b1,r,lsb,xy`, `b2,bgr,lsb,xy`.
- **For JPG dimension trick**: less common than PNG; the metadata is in `SOF0` segment.
- **MP4/MOV containers** have `moov` and `mdat` atoms. Trailing data after `mdat` end = stego.

---

## 16. Sources / further reading (keep offline)

- **HackTricks /generic-methodologies-and-resources/brute-force#hashes** — brute reference.
- **HackTricks /forensics/stego-tricks** — comprehensive stego cheat.
- **CTF101 — Forensics & Steganography** (ctf101.org).
- **CTF Field Guide** (Trail of Bits).
- **dCode.fr** — cipher identifier + decoders.
- **CyberChef** (gchq.github.io/CyberChef) — the multi-stage Swiss army knife.
- **Aperisolve.com** — first-pass image analyzer.
- **StegOnline** (stegonline.georgeom.net).
- **PayloadsAllTheThings/Steganography**.
- **stego-toolkit Docker** (dominicbreuker/stego-toolkit GitHub).
- **stegoveritas GitHub**.
- **zsteg GitHub** (zed-0xff/zsteg).
- **stegsolve.jar** archived mirrors.
- **stegseek GitHub** (RickdeJager/stegseek).
- **bkcrack GitHub** (kimci86/bkcrack).
- **multimon-ng GitHub** (EliasOenal/multimon-ng).
- **qsstv** (SourceForge).
- **JohnHammond YouTube** — stego CTF walkthroughs.
- **LiveOverflow YouTube** — stego CTF walkthroughs.
- **CTFtime.org writeups** — search "stego", "forensics".
- **PicoCTF practice** — many beginner stego with explanations.
- **HackTheBox archives** — search "challenges/misc" + "stego".
- **DEF CON Quals / Finals** writeups (yearly).
- **SANS DFIR Posters** — file-format internals.
- **PNG spec (W3C)**, **JPEG spec (T.81)** — for advanced format manipulation.
- **forensics-wiki.org** — file format references.

---

**Print this. Drill the §0 5-step recon + §10 decision tree until you can fingerprint and try the right 3 tools in <60 seconds. Hard stego CTF = the same `file` → `exiftool` → `binwalk` → `strings` → `zsteg` chain you already know, behind one more encoding layer or a less-common format-specific trick. When stuck for >10 minutes, throw `stegoveritas` or `aperisolve` and use the next 10 minutes to re-read the challenge for hints.**
