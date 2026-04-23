# =============================================================================
# IMPLEMENTASI AES-CBC DENGAN TAMPILAN GUI (Graphical User Interface)
# Menggunakan: Tkinter (bawaan Python) + PyCryptodome
# =============================================================================
# Instalasi library tambahan: pip install pycryptodome
# Tkinter sudah tersedia secara bawaan di Python (tidak perlu install)
# =============================================================================

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import base64


# =============================================================================
# LOGIKA ENKRIPSI & DEKRIPSI AES-CBC
# =============================================================================

def enkripsi_aes(plaintext: str, key: bytes) -> tuple[str, bytes]:
    """Mengenkripsi plaintext menggunakan AES mode CBC."""
    plaintext_bytes = plaintext.encode('utf-8')
    iv = get_random_bytes(16)                          # Generate IV acak 16 byte
    cipher = AES.new(key, AES.MODE_CBC, iv)            # Buat objek cipher CBC
    padded = pad(plaintext_bytes, AES.block_size)      # Padding PKCS7
    ciphertext = cipher.encrypt(padded)                # Enkripsi
    # Gabungkan IV + ciphertext lalu encode Base64
    return base64.b64encode(iv + ciphertext).decode('utf-8'), iv


def dekripsi_aes(ciphertext_b64: str, key: bytes) -> str:
    """Mendekripsi ciphertext menggunakan AES mode CBC."""
    raw = base64.b64decode(ciphertext_b64)             # Decode Base64
    iv = raw[:16]                                      # Ekstrak IV (16 byte pertama)
    ciphertext = raw[16:]                              # Sisa adalah ciphertext
    cipher = AES.new(key, AES.MODE_CBC, iv)            # Buat objek cipher dengan IV sama
    decrypted = cipher.decrypt(ciphertext)             # Dekripsi
    return unpad(decrypted, AES.block_size).decode('utf-8')  # Hapus padding → string


# =============================================================================
# KELAS APLIKASI GUI
# =============================================================================

class AESApp:
    """Kelas utama aplikasi GUI AES Enkripsi & Dekripsi."""

    # ── Palet Warna (Tema Profesional) ────────────────────────────
    BG_DARK     = "#1E1E2E"   # Latar belakang utama (dark navy)
    BG_CARD     = "#2A2A3E"   # Latar kartu/panel
    BG_INPUT    = "#313149"   # Latar kotak input
    ACCENT_BLUE = "#7C83FD"   # Warna aksen biru-ungu
    ACCENT_GREEN= "#50FA7B"   # Warna aksen hijau (sukses)
    ACCENT_RED  = "#FF5555"   # Warna aksen merah (error)
    ACCENT_GOLD = "#FFB86C"   # Warna aksen emas (kunci)
    TEXT_MAIN   = "#F8F8F2"   # Teks utama (putih hangat)
    TEXT_SUB    = "#A0A0BA"   # Teks sekunder (abu terang)
    BTN_ENC     = "#5B5FEF"   # Warna tombol enkripsi
    BTN_DEC     = "#3DAA6D"   # Warna tombol dekripsi
    BTN_CLR     = "#BF4040"   # Warna tombol clear
    BTN_COPY    = "#555577"   # Warna tombol copy

    def __init__(self, root: tk.Tk):
        self.root = root
        self.aes_key = None      # Kunci AES disimpan di sini
        self._setup_window()
        self._build_ui()
        self._generate_key()     # Auto-generate kunci saat program dibuka

    # ── Konfigurasi Window ─────────────────────────────────────────
    def _setup_window(self):
        self.root.title("AES Encryption & Decryption — Mode CBC")
        self.root.geometry("720x780")
        self.root.resizable(False, False)
        self.root.configure(bg=self.BG_DARK)
        # Posisikan window di tengah layar
        self.root.eval('tk::PlaceWindow . center')

    # ── Membangun Seluruh UI ───────────────────────────────────────
    def _build_ui(self):
        self._build_header()
        self._build_key_panel()
        self._build_input_panel()
        self._build_action_buttons()
        self._build_output_panel()
        self._build_footer()

    # ── Header / Judul Aplikasi ────────────────────────────────────
    def _build_header(self):
        header_frame = tk.Frame(self.root, bg=self.BG_DARK, pady=18)
        header_frame.pack(fill="x")

        # Ikon gembok dan judul
        tk.Label(
            header_frame,
            text="🔐  AES Encryption & Decryption",
            font=("Segoe UI", 18, "bold"),
            bg=self.BG_DARK,
            fg=self.ACCENT_BLUE,
        ).pack()

        tk.Label(
            header_frame,
            text="Mode CBC (Cipher Block Chaining)  •  128-bit Key  •  PyCryptodome",
            font=("Segoe UI", 9),
            bg=self.BG_DARK,
            fg=self.TEXT_SUB,
        ).pack(pady=(2, 0))

        # Garis pemisah
        ttk.Separator(self.root, orient="horizontal").pack(fill="x", padx=20)

    # ── Panel Kunci AES ────────────────────────────────────────────
    def _build_key_panel(self):
        card = tk.Frame(self.root, bg=self.BG_CARD, bd=0, relief="flat")
        card.pack(fill="x", padx=20, pady=(14, 0))
        card.pack_propagate(False)
        card.configure(height=80)

        inner = tk.Frame(card, bg=self.BG_CARD, padx=16, pady=10)
        inner.pack(fill="both", expand=True)

        # Label judul panel
        tk.Label(
            inner, text="🔑  Kunci AES (128-bit / 16 byte)",
            font=("Segoe UI", 10, "bold"),
            bg=self.BG_CARD, fg=self.ACCENT_GOLD,
        ).grid(row=0, column=0, sticky="w")

        # Kotak tampil kunci (hex)
        self.key_var = tk.StringVar(value="Belum digenerate...")
        key_entry = tk.Entry(
            inner,
            textvariable=self.key_var,
            font=("Consolas", 9),
            bg=self.BG_INPUT, fg=self.ACCENT_GOLD,
            relief="flat", state="readonly",
            readonlybackground=self.BG_INPUT,
            insertbackground=self.TEXT_MAIN,
            width=45,
        )
        key_entry.grid(row=1, column=0, sticky="ew", pady=(4, 0))

        # Tombol Generate Key baru
        btn_gen = tk.Button(
            inner,
            text="⟳  Generate Key Baru",
            font=("Segoe UI", 9, "bold"),
            bg=self.ACCENT_BLUE, fg="white",
            activebackground="#5B60CC", activeforeground="white",
            relief="flat", cursor="hand2", padx=10, pady=4,
            command=self._generate_key,
        )
        btn_gen.grid(row=1, column=1, padx=(10, 0), pady=(4, 0))
        inner.columnconfigure(0, weight=1)

    # ── Panel Input Plaintext / Ciphertext ────────────────────────
    def _build_input_panel(self):
        # ── Plaintext Input ──
        self._section_label("📝  Plaintext Input", pady_top=14)
        self.txt_plain = self._text_box(height=5, placeholder="Ketik teks yang ingin dienkripsi di sini...")

        # ── Ciphertext Input (untuk dekripsi manual) ──
        self._section_label("🔒  Ciphertext Input (Base64)", pady_top=10)
        self.txt_cipher_input = self._text_box(height=4, placeholder="Tempel ciphertext di sini untuk didekripsi...")

    # ── Tombol Aksi ────────────────────────────────────────────────
    def _build_action_buttons(self):
        btn_frame = tk.Frame(self.root, bg=self.BG_DARK, pady=12)
        btn_frame.pack(fill="x", padx=20)

        btn_config = [
            ("🔒  ENKRIPSI", self.BTN_ENC,  "#4A4ECC", self._do_enkripsi),
            ("🔓  DEKRIPSI", self.BTN_DEC,  "#2E8A55", self._do_dekripsi),
            ("🧹  BERSIHKAN", self.BTN_CLR, "#9E3030", self._clear_all),
        ]

        for i, (label, bg, active_bg, cmd) in enumerate(btn_config):
            btn = tk.Button(
                btn_frame,
                text=label,
                font=("Segoe UI", 10, "bold"),
                bg=bg, fg="white",
                activebackground=active_bg, activeforeground="white",
                relief="flat", cursor="hand2",
                padx=20, pady=8, width=14,
                command=cmd,
            )
            btn.grid(row=0, column=i, padx=6)

        btn_frame.columnconfigure((0, 1, 2), weight=1)

    # ── Panel Output ───────────────────────────────────────────────
    def _build_output_panel(self):
        # ── Output Ciphertext ──
        self._section_label("🔒  Hasil Enkripsi (Ciphertext)", pady_top=0)
        self.txt_cipher_out = self._text_box(height=4, editable=False, fg=self.ACCENT_BLUE)
        self._copy_button(self.txt_cipher_out)

        # ── Output Plaintext dekripsi ──
        self._section_label("🔓  Hasil Dekripsi (Plaintext)", pady_top=8)
        self.txt_plain_out = self._text_box(height=3, editable=False, fg=self.ACCENT_GREEN)
        self._copy_button(self.txt_plain_out)

        # ── Status bar ──
        self.status_var = tk.StringVar(value="✅  Siap digunakan · Kunci AES telah digenerate")
        tk.Label(
            self.root,
            textvariable=self.status_var,
            font=("Segoe UI", 9),
            bg=self.BG_DARK, fg=self.TEXT_SUB,
            anchor="w", padx=22,
        ).pack(fill="x", pady=(6, 0))

    # ── Footer ─────────────────────────────────────────────────────
    def _build_footer(self):
        ttk.Separator(self.root, orient="horizontal").pack(fill="x", padx=20, pady=(10, 0))
        tk.Label(
            self.root,
            text="Implementasi AES  ·  Mode CBC  ·  PyCryptodome  ·  Python & Tkinter",
            font=("Segoe UI", 8),
            bg=self.BG_DARK, fg=self.TEXT_SUB,
        ).pack(pady=8)

    # ──────────────────────────────────────────────────────────────
    # HELPER: Buat label section
    # ──────────────────────────────────────────────────────────────
    def _section_label(self, text: str, pady_top: int = 10):
        tk.Label(
            self.root, text=text,
            font=("Segoe UI", 10, "bold"),
            bg=self.BG_DARK, fg=self.TEXT_MAIN,
            anchor="w",
        ).pack(fill="x", padx=22, pady=(pady_top, 2))

    # HELPER: Buat kotak teks (ScrolledText)
    def _text_box(self, height: int = 4, editable: bool = True,
                  placeholder: str = "", fg: str = None) -> scrolledtext.ScrolledText:
        txt = scrolledtext.ScrolledText(
            self.root,
            height=height,
            font=("Consolas", 10),
            bg=self.BG_INPUT,
            fg=fg if fg else self.TEXT_MAIN,
            insertbackground=self.TEXT_MAIN,
            relief="flat",
            padx=10, pady=8,
            wrap="word",
            state="normal" if editable else "disabled",
        )
        txt.pack(fill="x", padx=20, pady=(0, 2))

        # Tambahkan teks placeholder jika tersedia
        if placeholder and editable:
            txt.insert("1.0", placeholder)
            txt.configure(fg=self.TEXT_SUB)

            def on_focus_in(event, t=txt, ph=placeholder):
                if t.get("1.0", "end-1c") == ph:
                    t.delete("1.0", "end")
                    t.configure(fg=self.TEXT_MAIN)

            def on_focus_out(event, t=txt, ph=placeholder):
                if not t.get("1.0", "end-1c").strip():
                    t.insert("1.0", ph)
                    t.configure(fg=self.TEXT_SUB)

            txt.bind("<FocusIn>", on_focus_in)
            txt.bind("<FocusOut>", on_focus_out)

        return txt

    # HELPER: Tombol salin ke clipboard di bawah text box
    def _copy_button(self, target_txt: scrolledtext.ScrolledText):
        def do_copy():
            content = target_txt.get("1.0", "end-1c")
            if content:
                self.root.clipboard_clear()
                self.root.clipboard_append(content)
                self._set_status("📋  Teks berhasil disalin ke clipboard!", color=self.ACCENT_GREEN)

        tk.Button(
            self.root,
            text="📋  Salin",
            font=("Segoe UI", 8),
            bg=self.BTN_COPY, fg=self.TEXT_SUB,
            activebackground="#666688", activeforeground="white",
            relief="flat", cursor="hand2",
            padx=8, pady=2,
            command=do_copy,
        ).pack(anchor="e", padx=22, pady=(0, 2))

    # ──────────────────────────────────────────────────────────────
    # AKSI: Generate Kunci AES Baru
    # ──────────────────────────────────────────────────────────────
    def _generate_key(self):
        """Men-generate kunci AES 128-bit baru secara acak."""
        self.aes_key = get_random_bytes(16)
        self.key_var.set(self.aes_key.hex().upper())
        self._set_status("🔑  Kunci AES baru berhasil digenerate!", color=self.ACCENT_GOLD)

    # ──────────────────────────────────────────────────────────────
    # AKSI: Enkripsi
    # ──────────────────────────────────────────────────────────────
    def _do_enkripsi(self):
        """Mengambil plaintext dari input, mengenkripsinya, dan menampilkan ciphertext."""
        plaintext = self._get_text(self.txt_plain)
        if not plaintext:
            messagebox.showwarning("Input Kosong", "Mohon masukkan teks yang ingin dienkripsi.")
            return
        if self.aes_key is None:
            self._generate_key()

        try:
            # Jalankan enkripsi AES-CBC
            ciphertext_b64, _ = enkripsi_aes(plaintext, self.aes_key)

            # Tampilkan hasil di kotak output ciphertext
            self._set_text(self.txt_cipher_out, ciphertext_b64)
            # Juga salin ke kotak input cipher (untuk kemudahan dekripsi)
            self._set_text(self.txt_cipher_input, ciphertext_b64)
            # Bersihkan output plaintext lama
            self._set_text(self.txt_plain_out, "")

            self._set_status("✅  Enkripsi berhasil! Ciphertext telah ditampilkan.", color=self.ACCENT_GREEN)

        except Exception as e:
            messagebox.showerror("Error Enkripsi", f"Terjadi kesalahan:\n{e}")
            self._set_status(f"❌  Error enkripsi: {e}", color=self.ACCENT_RED)

    # ──────────────────────────────────────────────────────────────
    # AKSI: Dekripsi
    # ──────────────────────────────────────────────────────────────
    def _do_dekripsi(self):
        """Mengambil ciphertext dari input, mendekripsinya, dan menampilkan plaintext."""
        ciphertext_b64 = self._get_text(self.txt_cipher_input)
        if not ciphertext_b64:
            messagebox.showwarning("Input Kosong", "Mohon masukkan ciphertext yang ingin didekripsi.")
            return
        if self.aes_key is None:
            messagebox.showerror("Tidak Ada Kunci", "Kunci AES belum tersedia. Klik 'Generate Key Baru'.")
            return

        try:
            # Jalankan dekripsi AES-CBC
            plaintext = dekripsi_aes(ciphertext_b64, self.aes_key)

            # Tampilkan hasil plaintext di kotak output
            self._set_text(self.txt_plain_out, plaintext)

            self._set_status("✅  Dekripsi berhasil! Plaintext telah dipulihkan.", color=self.ACCENT_GREEN)

        except ValueError:
            # Terjadi jika kunci salah atau ciphertext rusak
            messagebox.showerror(
                "Dekripsi Gagal",
                "Kunci tidak cocok atau ciphertext tidak valid.\n"
                "Pastikan menggunakan kunci yang sama saat enkripsi."
            )
            self._set_status("❌  Dekripsi gagal: Kunci salah atau data rusak.", color=self.ACCENT_RED)
        except Exception as e:
            messagebox.showerror("Error Dekripsi", f"Terjadi kesalahan:\n{e}")
            self._set_status(f"❌  Error dekripsi: {e}", color=self.ACCENT_RED)

    # ──────────────────────────────────────────────────────────────
    # AKSI: Bersihkan semua field
    # ──────────────────────────────────────────────────────────────
    def _clear_all(self):
        """Membersihkan seluruh kotak input dan output."""
        PLACEHOLDER_PLAIN  = "Ketik teks yang ingin dienkripsi di sini..."
        PLACEHOLDER_CIPHER = "Tempel ciphertext di sini untuk didekripsi..."

        # Reset plaintext input ke placeholder
        self.txt_plain.configure(state="normal")
        self.txt_plain.delete("1.0", "end")
        self.txt_plain.insert("1.0", PLACEHOLDER_PLAIN)
        self.txt_plain.configure(fg=self.TEXT_SUB)

        # Reset cipher input ke placeholder
        self.txt_cipher_input.configure(state="normal")
        self.txt_cipher_input.delete("1.0", "end")
        self.txt_cipher_input.insert("1.0", PLACEHOLDER_CIPHER)
        self.txt_cipher_input.configure(fg=self.TEXT_SUB)

        # Bersihkan output fields
        self._set_text(self.txt_cipher_out, "")
        self._set_text(self.txt_plain_out, "")

        self._set_status("🧹  Semua field berhasil dibersihkan.", color=self.TEXT_SUB)

    # ──────────────────────────────────────────────────────────────
    # HELPER: Baca isi text box
    # ──────────────────────────────────────────────────────────────
    def _get_text(self, widget: scrolledtext.ScrolledText) -> str:
        raw = widget.get("1.0", "end-1c").strip()
        # Abaikan jika isinya adalah teks placeholder
        placeholders = [
            "Ketik teks yang ingin dienkripsi di sini...",
            "Tempel ciphertext di sini untuk didekripsi...",
        ]
        return "" if raw in placeholders else raw

    # HELPER: Set isi text box (readonly)
    def _set_text(self, widget: scrolledtext.ScrolledText, content: str):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        if content:
            widget.insert("1.0", content)
        widget.configure(state="disabled")

    # HELPER: Update status bar
    def _set_status(self, message: str, color: str = None):
        self.status_var.set(message)
        if color:
            # Temukan label status dan update warnanya
            for widget in self.root.pack_slaves():
                if isinstance(widget, tk.Label) and widget.cget("textvariable") == str(self.status_var):
                    widget.configure(fg=color)
                    break


# =============================================================================
# ENTRY POINT
# =============================================================================
if __name__ == "__main__":
    root = tk.Tk()
    app = AESApp(root)
    root.mainloop()
