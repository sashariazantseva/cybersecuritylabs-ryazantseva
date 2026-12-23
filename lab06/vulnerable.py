"""
ВРАЗЛИВА версія: введення користувача вставляється прямо в текст SQL-запиту.
Тільки для навчання на власній локальній базі!
"""
import sqlite3


def login(con: sqlite3.Connection, username: str, password: str):
    query = ("SELECT id, username, role FROM users "
             f"WHERE username = '{username}' AND password = '{password}'")
    return con.execute(query).fetchall(), query


def search(con: sqlite3.Connection, text: str):
    query = ("SELECT full_name, group_name, email, phone FROM students "
             f"WHERE full_name LIKE '%{text}%'")
    return con.execute(query).fetchall(), query


def student(con: sqlite3.Connection, student_id: str):
    query = f"SELECT full_name, group_name, avg_grade FROM students WHERE id = {student_id}"
    return con.execute(query).fetchall(), query
