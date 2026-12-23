"""Логування і розпізнавання спроб SQL-ін'єкцій (додатковий захисний механізм)."""
import re
import sqlite3
from datetime import datetime

PATTERNS = [
    (r"'\s*(or|and)\s+", "лапка + OR/AND (обхід умови)"),
    (r"\bunion\b.*\bselect\b", "UNION SELECT (витяг інших таблиць)"),
    (r"--|#|/\*", "коментар SQL (відкидає решту запиту)"),
    (r";\s*\w+", "кілька команд через ; (stacked query)"),
    (r"\b(drop|delete|update|insert|alter)\b", "команда зміни даних"),
    (r"\b(\d+)\s*=\s*\1\b", "завжди істинна умова (1=1)"),
    (r"\b(substr|sqlite_master|randomblob|sleep)\b", "сліпа ін'єкція / розвідка"),
]


def detect(value: str):
    found = [name for pat, name in PATTERNS if re.search(pat, value, re.I)]
    return found


def log(con: sqlite3.Connection, version: str, form: str, value: str, verdict: str, ip: str = "127.0.0.1"):
    con.execute("INSERT INTO attack_log (time, version, form, input, verdict, ip) VALUES (?, ?, ?, ?, ?, ?)",
                (datetime.now().strftime("%d.%m.%Y %H:%M:%S"), version, form, value[:200], verdict, ip))
    con.commit()
