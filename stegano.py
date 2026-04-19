"""
stegano.py — LSB Steganography Tool
Nasconde (o estrae) testo/codice dentro un'immagine PNG
usando i bit meno significativi dei canali RGB.

Uso:
  python stegano.py encode input.png output.png "testo o codice"
  python stegano.py encode input.png output.png --file codice.py
  python stegano.py decode output.png
"""

import sys
import struct
from pathlib import Path

try:
    from PIL import Image
except ImportError:
    print("[!] Pillow non trovato. Installalo con: pip install pillow")
    sys.exit(1)


# ─────────────────────────────────────────────
#  COSTANTI
# ─────────────────────────────────────────────

DELIMITER = b"\x00\xFF\x00\xFF\xDE\xAD"  # marcatore di fine messaggio
HEADER_SIZE = 4                           # 4 byte per la lunghezza del payload


# ─────────────────────────────────────────────
#  CORE: bit-level encoding / decoding
# ─────────────────────────────────────────────

def _bytes_to_bits(data: bytes) -> list[int]:
    """Converte bytes in lista di bit (MSB first)."""
    bits = []
    for byte in data:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    return bits


def _bits_to_bytes(bits: list[int]) -> bytes:
    """Riconverte lista di bit in bytes."""
    result = bytearray()
    for i in range(0, len(bits), 8):
        chunk = bits[i:i+8]
        if len(chunk) < 8:
            break
        byte = 0
        for bit in chunk:
            byte = (byte << 1) | bit
        result.append(byte)
    return bytes(result)


def _capacity(img: Image.Image) -> int:
    """Quanti byte possiamo nascondere in questa immagine (1 bit per canale RGB)."""
    w, h = img.size
    channels = 3  # R, G, B
    total_bits = w * h * channels
    return total_bits // 8


# ─────────────────────────────────────────────
#  ENCODE
# ─────────────────────────────────────────────

def encode(src_path: str, dst_path: str, payload: str | bytes) -> None:
    """Nasconde `payload` dentro l'immagine sorgente e salva in dst_path."""

    if isinstance(payload, str):
        payload = payload.encode("utf-8")

    # Aggiungiamo header (lunghezza) + payload + delimiter
    full_data = struct.pack(">I", len(payload)) + payload + DELIMITER
    bits = _bytes_to_bits(full_data)

    img = Image.open(src_path).convert("RGB")
    pixels = list(img.getdata())

    cap = _capacity(img)
    if len(full_data) > cap:
        raise ValueError(
            f"Payload troppo grande! Max {cap} byte, hai {len(full_data)} byte."
        )

    flat = []
    for r, g, b in pixels:
        flat.extend([r, g, b])

    for i, bit in enumerate(bits):
        flat[i] = (flat[i] & 0xFE) | bit  # sostituisce solo il bit meno significativo

    new_pixels = []
    for i in range(0, len(flat), 3):
        new_pixels.append((flat[i], flat[i+1], flat[i+2]))

    out = Image.new("RGB", img.size)
    out.putdata(new_pixels)
    out.save(dst_path, format="PNG")  # sempre PNG per non perdere i bit

    print(f"[✓] Payload di {len(payload)} byte nascosto con successo in '{dst_path}'")
    print(f"    Capacità immagine: {cap} byte  |  Usato: {len(full_data)} byte  "
          f"({len(full_data)/cap*100:.1f}%)")


# ─────────────────────────────────────────────
#  DECODE
# ─────────────────────────────────────────────

def decode(src_path: str) -> str:
    """Estrae e restituisce il testo nascosto nell'immagine."""

    img = Image.open(src_path).convert("RGB")
    pixels = list(img.getdata())

    flat = []
    for r, g, b in pixels:
        flat.extend([r, g, b])

    # Leggi i primi HEADER_SIZE*8 bit per ottenere la lunghezza del payload
    header_bits = flat[:HEADER_SIZE * 8]
    header_bits = [v & 1 for v in header_bits]
    payload_len = struct.unpack(">I", _bits_to_bytes(header_bits))[0]

    if payload_len == 0 or payload_len > _capacity(img):
        raise ValueError("Nessun payload trovato o immagine corrotta.")

    # Leggi i bit del payload reale
    total_bits_needed = (HEADER_SIZE + payload_len + len(DELIMITER)) * 8
    data_bits = [v & 1 for v in flat[HEADER_SIZE * 8 : HEADER_SIZE * 8 + payload_len * 8]]

    payload = _bits_to_bytes(data_bits)

    # Verifica delimiter
    delimiter_start = HEADER_SIZE * 8 + payload_len * 8
    delim_bits = [v & 1 for v in flat[delimiter_start : delimiter_start + len(DELIMITER) * 8]]
    found_delim = _bits_to_bytes(delim_bits)

    if found_delim != DELIMITER:
        raise ValueError("Delimiter non trovato — l'immagine potrebbe non contenere dati nascosti.")

    return payload.decode("utf-8")


# ─────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────

def usage():
    print(__doc__)
    sys.exit(0)


def main():
    args = sys.argv[1:]

    if not args or args[0] in ("-h", "--help"):
        usage()

    mode = args[0].lower()

    if mode == "encode":
        if len(args) < 4:
            print("[!] encode richiede: input.png output.png <testo> oppure --file <file>")
            sys.exit(1)

        src, dst = args[1], args[2]

        if args[3] == "--file":
            if len(args) < 5:
                print("[!] Specifica il file da nascondere dopo --file")
                sys.exit(1)
            payload = Path(args[4]).read_bytes()
            print(f"[i] Caricato file '{args[4]}' ({len(payload)} byte)")
        else:
            payload = " ".join(args[3:])  # supporta testo con spazi

        encode(src, dst, payload)

    elif mode == "decode":
        if len(args) < 2:
            print("[!] decode richiede: immagine.png")
            sys.exit(1)

        result = decode(args[1])
        print("\n── PAYLOAD ESTRATTO ──────────────────────────")
        print(result)
        print("──────────────────────────────────────────────")

    else:
        print(f"[!] Modalità sconosciuta: '{mode}'. Usa 'encode' o 'decode'.")
        sys.exit(1)


if __name__ == "__main__":
    main()
