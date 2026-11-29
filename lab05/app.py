"""
ЛР5 "Захищена електронна пошта" - Email-шифратор.
Автор: Рязанцева О.С., гр. 6.04.122.010.23.3

Вкладки:
  1. Ключі          - профілі (ім'я, прізвище, пошта, секретне слово), візитки для обміну
  2. Зашифрувати    - текст листа + вкладення -> зашифрований блок, .eml або Gmail
  3. Розшифрувати   - вставити блок або відкрити .eml -> текст і вкладення
  4. Демо обміну    - покроковий обмін між двома скриньками + що бачить сторонній
  5. Аналіз листа   - порівняння заголовків звичайного і зашифрованого листа

Запуск:  python app.py
"""
import base64
import json
import os
import tkinter as tk
import urllib.parse
import webbrowser
from pathlib import Path
from tkinter import ttk, filedialog, messagebox

import mailcrypt as M

HERE = Path(__file__).parent
os.chdir(HERE)
PROFILES, CONTACTS, OUT = HERE / "keys" / "profiles", HERE / "keys" / "contacts", HERE / "results"

ACCENT, SOFT = "#2E4057", "#F4F1EA"
GREEN, RED = "#1E8A4C", "#B03A2E"
PERSONAL = "Особистий ключ (тільки для себе)"


def short(s, n: int = 22) -> str:
    s = str(s)
    return s if len(s) <= 2 * n else f"{s[:n]}…{s[-8:]}"


def load_profile_file(p: Path) -> dict:
    d = json.loads(p.read_text("utf-8"))
    d["dh_private"], d["dh_public"] = int(d["dh_private"], 16), int(d["dh_public"], 16)
    return d


class MailApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ЛР5 · Захищена електронна пошта · Рязанцева О.С.")
        self.geometry("1120x780")
        self.configure(bg=SOFT)
        for d in (PROFILES, CONTACTS, OUT):
            d.mkdir(parents=True, exist_ok=True)
        self.profile = None
        self.attachments = []
        self.last_payload = None
        self._style()
        top = tk.Frame(self, bg=SOFT)
        top.pack(fill="x", padx=12, pady=(10, 6))
        ttk.Label(top, text="Email-шифратор (AES-256 + обмін ключами Діффі-Гелмана)",
                  style="Title.TLabel").pack(side="left")
        self.who = ttk.Label(top, text="профіль не обрано", style="Who.TLabel")
        self.who.pack(side="right")
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self._tab_keys()
        self._tab_encrypt()
        self._tab_decrypt()
        self._tab_demo()
        self._tab_analyze()
        self._reload_profiles()

    # ---------------------------------------------------------- стиль
    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", font=("Segoe UI", 10), background=SOFT)
        s.configure("TNotebook", background=SOFT)
        s.configure("TNotebook.Tab", padding=(14, 6), font=("Segoe UI", 10, "bold"))
        s.map("TNotebook.Tab", background=[("selected", "white")], foreground=[("selected", ACCENT)])
        s.configure("TFrame", background="white")
        s.configure("TLabel", background="white")
        s.configure("TLabelframe", background="white")
        s.configure("TLabelframe.Label", background="white", foreground=ACCENT,
                    font=("Segoe UI", 10, "bold"))
        s.configure("Title.TLabel", background=SOFT, foreground=ACCENT, font=("Segoe UI", 16, "bold"))
        s.configure("Who.TLabel", background=SOFT, foreground=ACCENT, font=("Segoe UI", 10, "bold"))
        s.configure("H.TLabel", font=("Segoe UI", 10, "bold"), foreground=ACCENT)
        s.configure("Accent.TButton", background=ACCENT, foreground="white",
                    font=("Segoe UI", 10, "bold"), padding=(12, 5))
        s.map("Accent.TButton", background=[("active", "#1E2B3B")])
        s.configure("Treeview", rowheight=25, font=("Segoe UI", 10))
        s.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))

    def _text(self, parent, h, mono=False):
        return tk.Text(parent, height=h, wrap="word", relief="solid", bd=1,
                       font=("Consolas", 10) if mono else ("Segoe UI", 10))

    def _status(self, label, ok, msg):
        label.configure(text=("✔ " if ok else "✘ ") + msg, foreground=GREEN if ok else RED)

    # ================================================== 1. Ключі
    def _tab_keys(self):
        f = ttk.Frame(self.tabs, padding=14)
        self.tabs.add(f, text="1 · Ключі")
        left = ttk.LabelFrame(f, text="Новий профіль (персональні дані)", padding=10)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.ent = {}
        for i, (key, lab, val) in enumerate([
                ("first", "Ім'я", "Олександра"), ("last", "Прізвище", "Рязанцева"),
                ("email", "Електронна адреса", ""), ("secret", "Секретне слово", "")]):
            ttk.Label(left, text=lab).grid(row=i, column=0, sticky="w", pady=3)
            e = ttk.Entry(left, width=34, show="•" if key == "secret" else "")
            e.insert(0, val)
            e.grid(row=i, column=1, sticky="w", pady=3)
            self.ent[key] = e
        ttk.Button(left, text="Створити профіль", style="Accent.TButton",
                   command=self.create_profile).grid(row=4, column=1, sticky="w", pady=8)
        ttk.Label(left, text="Секретне слово ніде не зберігається у відкритому вигляді.\n"
                             "З тих самих даних завжди виходять ті самі ключі.",
                  foreground="#666").grid(row=5, column=0, columnspan=2, sticky="w")

        right = ttk.LabelFrame(f, text="Активний профіль", padding=10)
        right.grid(row=0, column=1, sticky="nsew")
        self.prof_box = ttk.Combobox(right, state="readonly", width=48)
        self.prof_box.grid(row=0, column=0, sticky="w")
        self.prof_box.bind("<<ComboboxSelected>>", lambda e: self.load_profile(self.prof_box.get()))
        self.prof_info = self._text(right, 8, mono=True)
        self.prof_info.grid(row=1, column=0, sticky="nsew", pady=6)
        ttk.Button(right, text="Експортувати візитку (публічний ключ)",
                   command=self.export_card).grid(row=2, column=0, sticky="w")

        cont = ttk.LabelFrame(f, text="Контакти (отримані візитки)", padding=10)
        cont.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(10, 0))
        self.cont_tree = ttk.Treeview(cont, columns=("name", "email", "fp", "shared"),
                                      show="headings", height=6)
        for c, t, w in [("name", "Ім'я", 200), ("email", "Пошта", 250),
                        ("fp", "Відбиток ключа", 180), ("shared", "Спільний ключ (початок)", 300)]:
            self.cont_tree.heading(c, text=t)
            self.cont_tree.column(c, width=w)
        self.cont_tree.pack(fill="both", expand=True)
        ttk.Button(cont, text="Імпортувати візитку…", command=self.import_card).pack(anchor="w", pady=(6, 0))
        f.columnconfigure(1, weight=1)
        f.rowconfigure(1, weight=1)
        right.columnconfigure(0, weight=1)

    def _profile_path(self, email):
        return PROFILES / f"{email}.json"

    def create_profile(self):
        d = {k: e.get().strip() for k, e in self.ent.items()}
        if not all(d.values()):
            messagebox.showwarning("Ключі", "Заповніть усі поля")
            return
        p = M.make_profile(d["first"], d["last"], d["email"], d["secret"])
        data = dict(p, dh_private=hex(p["dh_private"]), dh_public=hex(p["dh_public"]))
        self._profile_path(d["email"]).write_text(json.dumps(data, ensure_ascii=False, indent=2), "utf-8")
        self.ent["secret"].delete(0, "end")
        self._reload_profiles(select=d["email"])

    def _reload_profiles(self, select=None):
        names = sorted(p.stem for p in PROFILES.glob("*.json"))
        self.prof_box["values"] = names
        if names:
            cur = self.profile["email"] if self.profile else None
            self.load_profile(select or (cur if cur in names else names[0]))
        self._reload_contacts()

    def load_profile(self, email):
        data = load_profile_file(self._profile_path(email))
        self.profile = data
        self.prof_box.set(email)
        self.who.configure(text=f"Я: {data['name']} <{email}>")
        self.prof_info.delete("1.0", "end")
        self.prof_info.insert("end",
            f"Ім'я:           {data['name']}\nПошта:          {email}\n"
            f"Особистий ключ: {short(data['passphrase'])}\n"
            f"   (SHA-256 від ім'я + прізвище + секретне слово)\n"
            f"Публічний DH:   {short(hex(data['dh_public']))}\n"
            f"Приватний DH:   •••••• (не передається)\n"
            f"Відбиток:       {data['fingerprint']}")
        self._reload_contacts()
        self._fill_recipients()

    def export_card(self, path=None):
        if not self.profile:
            return
        path = path or filedialog.asksaveasfilename(initialfile=f"card_{self.profile['email']}.json",
                                                    defaultextension=".json", initialdir=OUT)
        if path:
            Path(path).write_text(json.dumps(M.public_card(self.profile), ensure_ascii=False, indent=2), "utf-8")
            return path

    def import_card(self, path=None):
        path = path or filedialog.askopenfilename(filetypes=[("Візитка", "*.json")], initialdir=OUT)
        if not path:
            return
        card = json.loads(Path(path).read_text("utf-8"))
        if card.get("type") != "lab5-public-key":
            messagebox.showerror("Візитка", "Це не візитка ЛР5")
            return
        (CONTACTS / f"{card['email']}.json").write_text(json.dumps(card, ensure_ascii=False, indent=2), "utf-8")
        self._reload_contacts()
        self._fill_recipients()

    def contacts(self):
        out = {}
        for p in sorted(CONTACTS.glob("*.json")):
            c = json.loads(p.read_text("utf-8"))
            if not self.profile or c["email"] != self.profile["email"]:
                out[c["email"]] = c
        return out

    def _reload_contacts(self):
        if not hasattr(self, "cont_tree"):
            return
        self.cont_tree.delete(*self.cont_tree.get_children())
        for c in self.contacts().values():
            shared = M.shared_passphrase(self.profile, c)[:24] + "…" if self.profile else ""
            self.cont_tree.insert("", "end", values=(c["name"], c["email"], c["fingerprint"], shared))

    def passphrase_for(self, who):
        if who == PERSONAL:
            return self.profile["passphrase"], "personal"
        return M.shared_passphrase(self.profile, self.contacts()[who]), "dh"

    # ================================================== 2. Зашифрувати
    def _tab_encrypt(self):
        f = ttk.Frame(self.tabs, padding=14)
        self.tabs.add(f, text="2 · Зашифрувати")
        ttk.Label(f, text="Кому (ключ)").grid(row=0, column=0, sticky="w")
        self.to_box = ttk.Combobox(f, state="readonly", width=50)
        self.to_box.grid(row=0, column=1, sticky="w", pady=3)
        ttk.Label(f, text="Тема листа").grid(row=1, column=0, sticky="w")
        self.subject = ttk.Entry(f, width=53)
        self.subject.insert(0, "ЛР5: зашифрований лист")
        self.subject.grid(row=1, column=1, sticky="w", pady=3)
        ttk.Label(f, text="Повідомлення").grid(row=2, column=0, sticky="nw")
        self.msg = self._text(f, 6)
        self.msg.insert("1.0", "Привіт! Це зашифрований лист для лабораторної №5.")
        self.msg.grid(row=2, column=1, columnspan=3, sticky="nsew", pady=3)
        ttk.Label(f, text="Вкладення").grid(row=3, column=0, sticky="nw")
        af = ttk.Frame(f)
        af.grid(row=3, column=1, columnspan=3, sticky="ew")
        self.att_list = tk.Listbox(af, height=3, relief="solid", bd=1)
        self.att_list.pack(side="left", fill="x", expand=True)
        bf = ttk.Frame(af)
        bf.pack(side="left", padx=6)
        ttk.Button(bf, text="Додати файл…", command=self.add_attachment).pack(fill="x")
        ttk.Button(bf, text="Прибрати", command=self.clear_attachments).pack(fill="x", pady=2)
        ttk.Button(f, text="Зашифрувати", style="Accent.TButton",
                   command=self.do_encrypt).grid(row=4, column=1, sticky="w", pady=8)
        self.enc_status = ttk.Label(f, text="")
        self.enc_status.grid(row=4, column=2, columnspan=2, sticky="w")
        ttk.Label(f, text="Зашифрований лист (його і треба відправляти)",
                  style="H.TLabel").grid(row=5, column=0, columnspan=4, sticky="w")
        self.enc_out = self._text(f, 11, mono=True)
        self.enc_out.grid(row=6, column=0, columnspan=4, sticky="nsew")
        bb = ttk.Frame(f)
        bb.grid(row=7, column=0, columnspan=4, sticky="w", pady=(6, 0))
        ttk.Button(bb, text="Копіювати", command=self.copy_out).pack(side="left")
        ttk.Button(bb, text="Зберегти лист .eml", command=self.save_eml).pack(side="left", padx=6)
        ttk.Button(bb, text="Відкрити в Gmail", command=self.open_gmail).pack(side="left")
        f.columnconfigure(3, weight=1)
        f.rowconfigure(6, weight=1)

    def _fill_recipients(self):
        if hasattr(self, "from_box"):
            vals = list(self.contacts()) + [PERSONAL]
            for box in (self.to_box, self.from_box):
                cur = box.get()
                box["values"] = vals
                box.set(cur if cur in vals else vals[0])

    def add_attachment(self, path=None):
        path = path or filedialog.askopenfilename()
        if path:
            if os.path.getsize(path) > 2_000_000:
                messagebox.showwarning("Вкладення", "Файл більший за 2 МБ, для демо це забагато")
                return
            self.attachments.append(path)
            self.att_list.insert("end", f"{Path(path).name}  ({os.path.getsize(path)} байт)")

    def clear_attachments(self):
        self.attachments.clear()
        self.att_list.delete(0, "end")

    def do_encrypt(self):
        if not self.profile:
            messagebox.showwarning("Шифрування", "Спочатку створіть профіль")
            return
        pw, mode = self.passphrase_for(self.to_box.get())
        armored = M.seal(self.msg.get("1.0", "end").strip(), pw, self.attachments, mode,
                         self.profile["fingerprint"])
        self.enc_out.delete("1.0", "end")
        self.enc_out.insert("1.0", armored)
        self._status(self.enc_status, True,
                     f"зашифровано (AES-256-CBC, вкладень: {len(self.attachments)})")

    def _recipient_email(self):
        who = self.to_box.get()
        return self.profile["email"] if who == PERSONAL else who

    def copy_out(self):
        self.clipboard_clear()
        self.clipboard_append(self.enc_out.get("1.0", "end").strip())
        self._status(self.enc_status, True, "скопійовано, можна вставляти в лист")

    def save_eml(self, path=None):
        body = self.enc_out.get("1.0", "end").strip()
        if not body:
            return
        path = path or filedialog.asksaveasfilename(initialfile="encrypted_letter.eml",
                                                    defaultextension=".eml", initialdir=OUT)
        if path:
            M.make_eml(self.profile["email"], self._recipient_email(), self.subject.get(), body, path)
            self._status(self.enc_status, True, f"лист збережено: {Path(path).name}")

    def open_gmail(self):
        body = self.enc_out.get("1.0", "end").strip()
        query = urllib.parse.urlencode({"to": self._recipient_email(), "su": self.subject.get(),
                                        "body": body})
        webbrowser.open("https://mail.google.com/mail/?view=cm&fs=1&" + query)

    # ================================================== 3. Розшифрувати
    def _tab_decrypt(self):
        f = ttk.Frame(self.tabs, padding=14)
        self.tabs.add(f, text="3 · Розшифрувати")
        ttk.Label(f, text="Від кого (ключ)").grid(row=0, column=0, sticky="w")
        self.from_box = ttk.Combobox(f, state="readonly", width=50)
        self.from_box.grid(row=0, column=1, sticky="w", pady=3)
        ttk.Button(f, text="Відкрити .eml / .txt…", command=self.open_letter).grid(row=0, column=2, padx=6)
        ttk.Label(f, text="Вставте зашифрований лист", style="H.TLabel").grid(
            row=1, column=0, columnspan=3, sticky="w")
        self.dec_in = self._text(f, 10, mono=True)
        self.dec_in.grid(row=2, column=0, columnspan=4, sticky="nsew")
        ttk.Button(f, text="Розшифрувати", style="Accent.TButton",
                   command=self.do_decrypt).grid(row=3, column=0, sticky="w", pady=8)
        self.dec_status = ttk.Label(f, text="")
        self.dec_status.grid(row=3, column=1, columnspan=3, sticky="w")
        ttk.Label(f, text="Текст листа", style="H.TLabel").grid(row=4, column=0, sticky="w")
        self.dec_out = self._text(f, 6)
        self.dec_out.grid(row=5, column=0, columnspan=4, sticky="nsew")
        self.dec_files = ttk.Label(f, text="")
        self.dec_files.grid(row=6, column=0, columnspan=3, sticky="w", pady=(6, 0))
        ttk.Button(f, text="Зберегти вкладення", command=self.save_files).grid(row=6, column=3, sticky="e")
        f.columnconfigure(3, weight=1)
        f.rowconfigure(2, weight=1)
        f.rowconfigure(5, weight=1)

    def open_letter(self, path=None):
        path = path or filedialog.askopenfilename(filetypes=[("Лист", "*.eml *.txt"), ("Усі", "*.*")])
        if not path:
            return
        raw = Path(path).read_bytes()
        if str(path).lower().endswith(".eml"):
            from email import policy
            from email.parser import BytesParser
            msg = BytesParser(policy=policy.default).parsebytes(raw)
            body = msg.get_body(preferencelist=("plain", "html"))
            text = body.get_content() if body else ""
        else:
            text = raw.decode("utf-8", "replace")
        self.dec_in.delete("1.0", "end")
        self.dec_in.insert("1.0", text)

    def do_decrypt(self):
        try:
            pw, _ = self.passphrase_for(self.from_box.get())
            payload = M.open_sealed(self.dec_in.get("1.0", "end"), pw)
        except Exception as e:
            self.dec_out.delete("1.0", "end")
            self.dec_files.configure(text="")
            self.last_payload = None
            self._status(self.dec_status, False, str(e))
            return
        self.last_payload = payload
        self.dec_out.delete("1.0", "end")
        self.dec_out.insert("1.0", payload["text"])
        names = [x["name"] for x in payload["files"]]
        self.dec_files.configure(text="Вкладення: " + (", ".join(names) if names else "немає"))
        self._status(self.dec_status, True, "розшифровано, цілісність підтверджена (HMAC)")

    def save_files(self, folder=None):
        if self.last_payload and self.last_payload["files"]:
            folder = folder or filedialog.askdirectory(initialdir=OUT)
            if folder:
                saved = M.save_attachments(self.last_payload, folder)
                messagebox.showinfo("Вкладення", "Збережено:\n" + "\n".join(Path(p).name for p in saved))

    # ================================================== 4. Демо обміну
    def _tab_demo(self):
        f = ttk.Frame(self.tabs, padding=14)
        self.tabs.add(f, text="4 · Демо обміну")
        ttk.Label(f, text="Покроковий обмін: скринька А -> скринька Б, і що бачить сторонній",
                  style="H.TLabel").grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Button(f, text="Запустити демонстрацію", style="Accent.TButton",
                   command=self.run_demo).grid(row=1, column=0, sticky="w", pady=6)
        self.demo_tree = ttk.Treeview(f, columns=("step", "a", "b"), show="headings", height=8)
        for c, t, w in [("step", "Крок", 230), ("a", "Скринька А (відправник)", 380),
                        ("b", "Скринька Б (отримувач)", 380)]:
            self.demo_tree.heading(c, text=t)
            self.demo_tree.column(c, width=w)
        self.demo_tree.grid(row=2, column=0, columnspan=2, sticky="nsew")
        self.demo_tree.tag_configure("bad", foreground=RED)
        self.demo_tree.tag_configure("ok", foreground=GREEN)
        self.chart_frame = ttk.Frame(f)
        self.chart_frame.grid(row=3, column=0, columnspan=2, sticky="nsew", pady=(8, 0))
        f.columnconfigure(1, weight=1)
        f.rowconfigure(3, weight=1)

    def run_demo(self):
        profiles = sorted(PROFILES.glob("*.json"))
        if len(profiles) < 2:
            messagebox.showwarning("Демо", "Потрібно два профілі (дві скриньки) на вкладці «Ключі»")
            return
        a, b = load_profile_file(profiles[0]), load_profile_file(profiles[1])
        ca, cb = M.public_card(a), M.public_card(b)
        sa, sb = M.shared_passphrase(a, cb), M.shared_passphrase(b, ca)
        text = "Зустрічаємося завтра о 15:00"
        arm = M.seal(text, sa, mode="dh", sender=a["fingerprint"])
        body = M.parse_armor(arm)["body"]
        got = M.open_sealed(arm, sb)["text"]
        eve = M.make_profile("Сторонній", "Читач", "eve@example.com", "123")
        try:
            M.open_sealed(arm, M.shared_passphrase(eve, ca))
            eve_res = "прочитав (!)"
        except ValueError:
            eve_res = "сторонній: не зміг розшифрувати"
        rows = [
            ("1. Профілі", a["email"], b["email"], ""),
            ("2. Обмін візитками", "відбиток " + a["fingerprint"], "відбиток " + b["fingerprint"], ""),
            ("3. Спільний ключ (DH)", sa[:28] + "…", sb[:28] + "…", "ok" if sa == sb else "bad"),
            ("4. Текст листа", text, "", ""),
            ("5. Що йде поштою", body[:40] + "…", "", ""),
            ("6. Розшифровано", "", got, "ok" if got == text else "bad"),
            ("7. Чужий ключ", "", eve_res, "bad"),
        ]
        self.demo_tree.delete(*self.demo_tree.get_children())
        for step, x, y, tag in rows:
            self.demo_tree.insert("", "end", values=(step, x, y), tags=(tag,) if tag else ())
        plain = (text * 30).encode()
        self._chart(plain, base64.b64decode(M.encrypt_text(plain, sa))[16:])
        (OUT / "demo_exchange.txt").write_text(arm, "utf-8")

    def _chart(self, plain: bytes, cipher: bytes):
        from matplotlib.figure import Figure
        from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
        for w in self.chart_frame.winfo_children():
            w.destroy()
        fig = Figure(figsize=(10, 2.6), dpi=90)
        for i, (data, title, col) in enumerate([
                (plain, "Відкритий текст: кілька частих байтів", "#8a8a8a"),
                (cipher, "Шифротекст: байти розподілені рівномірно", ACCENT)]):
            ax = fig.add_subplot(1, 2, i + 1)
            ax.hist(list(data), bins=64, range=(0, 256), color=col)
            ax.set_title(title, fontsize=10)
            ax.set_xlabel("значення байта")
        fig.tight_layout()
        FigureCanvasTkAgg(fig, self.chart_frame).get_tk_widget().pack(fill="both", expand=True)

    # ================================================== 5. Аналіз листа
    def _tab_analyze(self):
        f = ttk.Frame(self.tabs, padding=14)
        self.tabs.add(f, text="5 · Аналіз листа")
        ttk.Label(f, text="Порівняння заголовків: що видно навіть після шифрування",
                  style="H.TLabel").grid(row=0, column=0, columnspan=3, sticky="w")
        self.eml = [None, None]
        ttk.Button(f, text="Звичайний лист .eml…", command=lambda: self.pick_eml(0)).grid(
            row=1, column=0, sticky="w", pady=6)
        ttk.Button(f, text="Зашифрований лист .eml…", command=lambda: self.pick_eml(1)).grid(
            row=1, column=1, sticky="w", pady=6)
        self.an_tree = ttk.Treeview(f, columns=("h", "plain", "enc"), show="headings", height=14)
        for c, t, w in [("h", "Заголовок / поле", 190), ("plain", "Звичайний лист", 400),
                        ("enc", "Зашифрований лист", 400)]:
            self.an_tree.heading(c, text=t)
            self.an_tree.column(c, width=w)
        self.an_tree.tag_configure("hidden", foreground=GREEN)
        self.an_tree.grid(row=2, column=0, columnspan=3, sticky="nsew")
        self.an_note = ttk.Label(f, text="", wraplength=1000, justify="left")
        self.an_note.grid(row=3, column=0, columnspan=3, sticky="w", pady=(8, 0))
        f.columnconfigure(2, weight=1)
        f.rowconfigure(2, weight=1)

    def pick_eml(self, i, path=None):
        path = path or filedialog.askopenfilename(filetypes=[("Лист", "*.eml")])
        if path:
            self.eml[i] = M.analyze_eml(path)
            self.compare()

    def compare(self):
        a, b = self.eml
        self.an_tree.delete(*self.an_tree.get_children())

        def get(e, k):
            if not e:
                return ""
            return next((v for h, v in e["headers"] if h.lower() == k.lower()), "-")

        def cnt(e, k):
            return sum(1 for h, _ in e["headers"] if h.lower() == k.lower()) if e else ""

        for k in ["From", "To", "Subject", "Date", "Message-ID", "Return-Path", "DKIM-Signature",
                  "Received-SPF", "Content-Type"]:
            self.an_tree.insert("", "end", values=(k, short(get(a, k), 30), short(get(b, k), 30)))
        self.an_tree.insert("", "end", values=("Received (вузлів)", cnt(a, "Received"), cnt(b, "Received")))
        self.an_tree.insert("", "end", values=("IP у Received", ", ".join(a["ips"][:3]) if a else "",
                                               ", ".join(b["ips"][:3]) if b else ""))
        self.an_tree.insert("", "end", values=("Вкладення (назви)", ", ".join(a["files"]) or "-" if a else "",
                                               ", ".join(b["files"]) or "-" if b else ""))

        def prev(e):
            return (e["body_preview"][:45].replace("\n", " ") + "…") if e else ""

        self.an_tree.insert("", "end", values=("Тіло листа", prev(a), prev(b)),
                            tags=("hidden",) if b and b["encrypted"] else ())
        if a and b:
            self.an_note.configure(text=(
                "Висновок: шифрування ховає тільки тіло листа і вкладення. Відправник, отримувач, "
                "тема, дата, шлях через сервери (Received, IP), назви вкладень і розмір залишаються видимими "
                "для поштових серверів і для будь-кого, хто має доступ до скриньки."))


if __name__ == "__main__":
    MailApp().mainloop()
