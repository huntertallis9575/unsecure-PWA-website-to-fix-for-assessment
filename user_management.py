import sqlite3 as sql
import time
import random
import bcrypt


def insertUser(username, password2, DoB2):
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    cur.execute(
        "INSERT INTO users (username,password,dateOfBirth) VALUES (?,?,?)",
        (username, password2, DoB2),
    )
    con.commit()
    con.close()


def retrieveUsers(username, password):
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    cur.execute(
        "SELECT password FROM users WHERE username = ?",
        (username,),
    )
    result = cur.fetchone()
    if result is None:
        con.close()
        return False

    # verify hashed password
    stored_hash = result[0]
    password_encoded = password.encode()
    if bcrypt.checkpw(password_encoded, stored_hash):
        # Rehash with current settings (in case bcrypt cost changed)
        new_hash = bcrypt.hashpw(password_encoded, bcrypt.gensalt())
        cur.execute(
            "UPDATE users SET password = ? WHERE username = ?",
            (new_hash, username),
        )
        con.commit()
        # Plain text log of visitor count as requested by Unsecure PWA management
        with open("visitor_log.txt", "r") as file:
            number = int(file.read().strip())
            number += 1
        with open("visitor_log.txt", "w") as file:
            file.write(str(number))
        # Simulate response time of heavy app for testing purposes
        time.sleep(random.randint(80, 90) / 1000)
        con.close()
        return True
    else:
        con.close()
        return False


def insertFeedback(feedback):
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    cur.execute("INSERT INTO feedback (feedback) VALUES (?)", (feedback,))
    con.commit()
    con.close()


def listFeedback():
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    data = cur.execute("SELECT * FROM feedback").fetchall()
    f = open("templates/partials/success_feedback.html", "w")
    for row in data:
        f.write("<p>\n")
        f.write(f"{row[1]}\n")
        f.write("</p>\n")
    f.close()
    con.close()
