# =============================================================================
# IMPLEMENTASI AES (Advanced Encryption Standard) MODE CBC
# Menggunakan Library: PyCryptodome
# =============================================================================
# Instalasi library: pip install pycryptodome
#
# Mode CBC (Cipher Block Chaining) dipilih karena:
# - Setiap blok ciphertext bergantung pada blok sebelumnya
# - Menggunakan IV (Initialization Vector) acak sehingga
#   plaintext yang sama menghasilkan ciphertext yang berbeda
# =============================================================================

from Crypto.Cipher import AES       # Modul utama AES dari PyCryptodome
from Crypto.Random import get_random_bytes  # Untuk generate byte acak (key & IV)
from Crypto.Util.Padding import pad, unpad  # Untuk menambah/menghapus padding PKCS7
import base64                        # Untuk encoding ciphertext agar bisa ditampilkan sebagai teks


# =============================================================================
# FUNGSI: ENKRIPSI
# =============================================================================
def enkripsi(plaintext: str, key: bytes) -> tuple[str, bytes]:
    """
    Mengenkripsi plaintext menggunakan AES mode CBC.

    Parameter:
        plaintext (str) : Teks yang ingin dienkripsi
        key       (bytes): Kunci AES 128-bit (16 byte)

    Return:
        ciphertext_b64 (str)  : Ciphertext dalam format Base64 (IV disisipkan di awal)
        iv             (bytes): Initialization Vector yang digunakan
    """

    # Langkah 1: Konversi plaintext (string) ke bytes menggunakan encoding UTF-8
    plaintext_bytes = plaintext.encode('utf-8')

    # Langkah 2: Generate IV (Initialization Vector) secara acak sebesar 16 byte
    # IV harus unik di setiap proses enkripsi untuk keamanan
    iv = get_random_bytes(16)

    # Langkah 3: Buat objek cipher AES dengan mode CBC dan IV yang telah dibuat
    cipher = AES.new(key, AES.MODE_CBC, iv)

    # Langkah 4: Terapkan padding PKCS7 agar panjang data menjadi kelipatan 16 byte
    # AES memerlukan data dalam kelipatan ukuran blok (16 byte)
    plaintext_padded = pad(plaintext_bytes, AES.block_size)

    # Langkah 5: Enkripsi data yang sudah di-padding
    ciphertext = cipher.encrypt(plaintext_padded)

    # Langkah 6: Gabungkan IV + ciphertext, lalu encode ke Base64
    # IV disimpan bersama ciphertext karena dibutuhkan saat dekripsi
    ciphertext_b64 = base64.b64encode(iv + ciphertext).decode('utf-8')

    return ciphertext_b64, iv


# =============================================================================
# FUNGSI: DEKRIPSI
# =============================================================================
def dekripsi(ciphertext_b64: str, key: bytes) -> str:
    """
    Mendekripsi ciphertext menggunakan AES mode CBC.

    Parameter:
        ciphertext_b64 (str)  : Ciphertext dalam format Base64 (mengandung IV di awal)
        key            (bytes): Kunci AES yang sama dengan yang digunakan saat enkripsi

    Return:
        plaintext (str): Teks asli hasil dekripsi
    """

    # Langkah 1: Decode Base64 kembali ke bytes
    raw = base64.b64decode(ciphertext_b64)

    # Langkah 2: Ekstrak IV dari 16 byte pertama
    # IV tidak rahasia, disimpan bersama ciphertext
    iv = raw[:16]

    # Langkah 3: Pisahkan ciphertext asli (byte ke-16 hingga akhir)
    ciphertext = raw[16:]

    # Langkah 4: Buat objek cipher AES untuk dekripsi dengan IV yang sama
    cipher = AES.new(key, AES.MODE_CBC, iv)

    # Langkah 5: Dekripsi ciphertext — hasilnya masih mengandung padding
    plaintext_padded = cipher.decrypt(ciphertext)

    # Langkah 6: Hapus padding PKCS7 untuk mendapatkan teks asli
    plaintext_bytes = unpad(plaintext_padded, AES.block_size)

    # Langkah 7: Konversi bytes kembali ke string (UTF-8)
    plaintext = plaintext_bytes.decode('utf-8')

    return plaintext


# =============================================================================
# FUNGSI: TAMPILKAN HASIL DENGAN FORMAT RAPI
# =============================================================================
def tampilkan_hasil(plaintext_asli, key, iv, ciphertext_b64, hasil_dekripsi):
    """Menampilkan semua hasil enkripsi dan dekripsi secara terformat."""

    print("\n" + "=" * 60)
    print("         HASIL IMPLEMENTASI AES-CBC")
    print("=" * 60)

    print(f"\n📝  PLAINTEXT ASLI     : {plaintext_asli}")

    print(f"\n🔑  KUNCI (Key)        : {key.hex().upper()}")
    print(f"    Panjang kunci      : {len(key) * 8} bit ({len(key)} byte)")

    print(f"\n🔀  IV (Init. Vector)  : {iv.hex().upper()}")
    print(f"    Panjang IV         : {len(iv) * 8} bit ({len(iv)} byte)")

    print(f"\n🔒  CIPHERTEXT (Base64): {ciphertext_b64}")
    print(f"    Panjang ciphertext : {len(ciphertext_b64)} karakter")

    print(f"\n🔓  HASIL DEKRIPSI     : {hasil_dekripsi}")

    # Verifikasi apakah hasil dekripsi sama dengan plaintext asli
    if plaintext_asli == hasil_dekripsi:
        print("\n✅  STATUS: Dekripsi BERHASIL — Plaintext cocok!")
    else:
        print("\n❌  STATUS: Dekripsi GAGAL — Plaintext tidak cocok!")

    print("=" * 60 + "\n")


# =============================================================================
# PROGRAM UTAMA
# =============================================================================
def main():
    print("=" * 60)
    print("    PROGRAM ENKRIPSI & DEKRIPSI AES-CBC (PyCryptodome)")
    print("=" * 60)

    # ── INPUT PENGGUNA ────────────────────────────────────────────
    print("\nMasukkan teks yang ingin dienkripsi.")
    print("(Teks bisa berupa kata, kalimat, atau paragraf)\n")
    plaintext = input("➤  Plaintext : ").strip()

    # Validasi: pastikan input tidak kosong
    if not plaintext:
        print("\n⚠  Error: Plaintext tidak boleh kosong!")
        return

    # ── GENERATE KUNCI OTOMATIS ───────────────────────────────────
    # Generate kunci AES 128-bit (16 byte) secara acak dan aman
    # Untuk AES-192 gunakan 24 byte, untuk AES-256 gunakan 32 byte
    key = get_random_bytes(16)
    print(f"\n🔑  Kunci AES 128-bit berhasil digenerate secara otomatis.")

    # ── PROSES ENKRIPSI ───────────────────────────────────────────
    print("\n⏳  Mengenkripsi plaintext...")
    ciphertext_b64, iv = enkripsi(plaintext, key)
    print("✅  Enkripsi selesai.")

    # ── PROSES DEKRIPSI ───────────────────────────────────────────
    print("⏳  Mendekripsi ciphertext...")
    hasil_dekripsi = dekripsi(ciphertext_b64, key)
    print("✅  Dekripsi selesai.")

    # ── TAMPILKAN SEMUA HASIL ─────────────────────────────────────
    tampilkan_hasil(plaintext, key, iv, ciphertext_b64, hasil_dekripsi)

    # ── SIMULASI KESALAHAN KUNCI ──────────────────────────────────
    print("─" * 60)
    print("🧪  SIMULASI: Dekripsi dengan kunci yang SALAH")
    print("─" * 60)
    kunci_salah = get_random_bytes(16)  # Kunci berbeda (acak)
    try:
        hasil_salah = dekripsi(ciphertext_b64, kunci_salah)
        print(f"   Hasil (tidak valid) : {hasil_salah}")
    except Exception as e:
        # Jika kunci salah, padding akan tidak valid dan memunculkan error
        print(f"   ❌ Error: {type(e).__name__} — {e}")
        print("   ✅ Sistem mendeteksi kunci salah — data terlindungi.\n")


# =============================================================================
# ENTRY POINT
# =============================================================================
if __name__ == "__main__":
    main()
