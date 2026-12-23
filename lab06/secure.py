"""
ЗАХИЩЕНА версія того самого функціоналу.

1. Параметризовані запити (знак ?): дані передаються окремо від тексту запиту,
   тому лапки та SQL-слова у введенні залишаються просто текстом.
2. Перевірка введення: довжина, тип (id тільки ціле число).
3. Паролі зберігаються як хеш PBKDF2 із сіллю, а не відкритим текстом.
4. Блокування входу після 5 невдалих спроб.
"""
import sqlite3
import time

from database import check_password

MAX_LEN = 50
MAX_FAILS, LOCK_SECONDS = 5, 60
_fails = {}          # username -> (кількість невдач, час першої)


class InputError(ValueError):
    pass


def _check_len(value: str, name: str):
    if len(value) > MAX_LEN:
        raise InputError(f"Поле «{name}» задовге (більше {MAX_LEN} символів)")


def login(con: sqlite3.Connection, username: str, password: str):
    _check_len(username, "логін")
    _check_len(password, "пароль")
    count, first = _fails.get(username, (0, 0))
    if count >= MAX_FAILS and time.time() - first < LOCK_SECONDS:
        raise InputError("Забагато невдалих спроб, вхід тимчасово заблоковано")
    query = "SELECT id, username, role, password_hash FROM users_safe WHERE username = ?"
    row = con.execute(query, (username,)).fetchone()
    if row and check_password(password, row[3]):
        _fails.pop(username, None)
        return [row[:3]], query + f"   параметри: ({username!r},)"
    if count == 0 or time.time() - first >= LOCK_SECONDS:
        _fails[username] = (1, time.time())
    else:
        _fails[username] = (count + 1, first)
    return [], query + f"   параметри: ({username!r},)"


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def search(con: sqlite3.Connection, text: str):
    _check_len(text, "пошук")
    query = ("SELECT full_name, group_name, email, phone FROM students "
             "WHERE full_name LIKE ? ESCAPE '\\'")
    param = f"%{_escape_like(text)}%"
    return con.execute(query, (param,)).fetchall(), query + f"   параметри: ({param!r},)"


def student(con: sqlite3.Connection, student_id: str):
    if not student_id.strip().isdigit():
        raise InputError("Номер студента має бути цілим числом")
    query = "SELECT full_name, group_name, avg_grade FROM students WHERE id = ?"
    return con.execute(query, (int(student_id),)).fetchall(), query + f"   параметри: ({int(student_id)},)"


def reset_lockouts():
    _fails.clear()
