"""
ЛР6. Створення навчальної бази даних SQLite.
Усі люди і дані вигадані, збіги випадкові.

Запуск:  python database.py   (створює students.db заново)
"""
import hashlib
import os
import sqlite3
from pathlib import Path

DB = Path(__file__).with_name("students.db")

STUDENTS = [
    ("Коваленко Марія Іванівна", "6.04.122.010.23.1", "m.kovalenko@example.com", "+380501112233", "12.03.2006", 88.4),
    ("Шевчук Андрій Петрович", "6.04.122.010.23.1", "a.shevchuk@example.com", "+380672223344", "05.07.2005", 74.0),
    ("Бондар Олена Сергіївна", "6.04.122.010.23.2", "o.bondar@example.com", "+380933334455", "21.11.2006", 91.2),
    ("Ткаченко Ігор Миколайович", "6.04.122.010.23.2", "i.tkachenko@example.com", "+380504445566", "30.01.2006", 67.5),
    ("Мельник Софія Олегівна", "6.04.122.010.23.3", "s.melnyk@example.com", "+380975556677", "14.09.2005", 82.9),
    ("Кравчук Денис Олександрович", "6.04.122.010.23.3", "d.kravchuk@example.com", "+380636667788", "02.02.2006", 79.3),
    ("Поліщук Анна Вікторівна", "6.04.122.010.23.3", "a.polishchuk@example.com", "+380687778899", "18.06.2006", 95.1),
    ("Савченко Максим Юрійович", "6.04.122.010.23.4", "m.savchenko@example.com", "+380508889900", "09.12.2005", 70.8),
]

# login, password, role  (паролі навмисно прості: це навчальна база)
USERS = [
    ("admin", "Adm1n#2026", "адміністратор"),
    ("dekanat", "dek2026", "деканат"),
    ("student", "qwerty123", "студент"),
]


def hash_password(password: str, salt: bytes = None) -> str:
    salt = salt or os.urandom(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return salt.hex() + "$" + h.hex()


def check_password(password: str, stored: str) -> bool:
    salt, _ = stored.split("$")
    return hash_password(password, bytes.fromhex(salt)) == stored


def create(path: Path = DB):
    if path.exists():
        path.unlink()
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE students (
            id INTEGER PRIMARY KEY, full_name TEXT, group_name TEXT,
            email TEXT, phone TEXT, birth_date TEXT, avg_grade REAL);
        -- таблиця для вразливої версії: паролі у відкритому вигляді (так робити не можна)
        CREATE TABLE users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
        -- таблиця для захищеної версії: тільки хеш пароля (PBKDF2 + сіль)
        CREATE TABLE users_safe (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT);
        CREATE TABLE attack_log (
            id INTEGER PRIMARY KEY, time TEXT, version TEXT, form TEXT,
            input TEXT, verdict TEXT, ip TEXT);
    """)
    con.executemany("INSERT INTO students (full_name, group_name, email, phone, birth_date, avg_grade) "
                    "VALUES (?, ?, ?, ?, ?, ?)", STUDENTS)
    con.executemany("INSERT INTO users (username, password, role) VALUES (?, ?, ?)", USERS)
    con.executemany("INSERT INTO users_safe (username, password_hash, role) VALUES (?, ?, ?)",
                    [(u, hash_password(p), r) for u, p, r in USERS])
    con.commit()
    con.close()
    return path


if __name__ == "__main__":
    print("Створено", create())
