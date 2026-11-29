"""
Консольна демонстрація ЛР5 (без вікна).  Запуск:  python demo.py
Створює дві тестові скриньки, обмінюється візитками, шифрує лист з вкладенням,
розшифровує його і показує, що сторонній ключ не підходить.
"""
import base64
import os
import tempfile

import mailcrypt as M

a = M.make_profile("Олександра", "Рязанцева", "box-a@example.com", "секрет А")
b = M.make_profile("Олександра", "Рязанцева", "box-b@example.com", "секрет Б")
eve = M.make_profile("Сторонній", "Читач", "eve@example.com", "123")

card_a, card_b = M.public_card(a), M.public_card(b)
print("Візитка А:", card_a["email"], card_a["fingerprint"])
print("Візитка Б:", card_b["email"], card_b["fingerprint"])

key_a = M.shared_passphrase(a, card_b)
key_b = M.shared_passphrase(b, card_a)
print("Спільний ключ однаковий:", key_a == key_b)

tmp = tempfile.mkdtemp()
att = os.path.join(tmp, "розклад.txt")
with open(att, "w", encoding="utf-8") as fh:
    fh.write("Пн: захист ЛР5\n")

letter = M.seal("Зустрічаємося завтра о 15:00", key_a, [att], "dh", a["fingerprint"])
print("\nЩо йде поштою:\n" + letter)

got = M.open_sealed(letter, key_b)
print("\nОтримувач прочитав:", got["text"])
print("Вкладення:", got["files"][0]["name"], "->",
      base64.b64decode(got["files"][0]["data"]).decode().strip())

try:
    M.open_sealed(letter, M.shared_passphrase(eve, card_a))
except ValueError as e:
    print("Сторонній:", e)

print("\nОсобистий ключ (як у прикладі методички):")
pw = M.personal_passphrase("Ivan", "Petrenko", "2024")
c = M.encrypt_text("Зустрічаємося завтра о 15:00".encode(), pw)
print("  ключ =", pw[:16] + "…", "\n  шифр =", c[:50] + "…")
print("  назад:", M.decrypt_text(c, pw).decode())
