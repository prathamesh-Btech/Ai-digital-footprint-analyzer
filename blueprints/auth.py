import sqlite3
from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from config import get_db_connection


auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard.dashboard"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = (request.form.get("full_name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        if not (full_name and email and password):
            return render_template("auth/register.html", error="All fields are required.")
        if len(password) < 6:
            return render_template("auth/register.html", error="Password must be at least 6 characters long.")

        hashed_password = generate_password_hash(password)

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM users WHERE LOWER(email)=LOWER(?)", (email,))
        if cur.fetchone():
            conn.close()
            return render_template("auth/register.html", error="An account with this email already exists.")

        try:
            cur.execute(
                "INSERT INTO users (full_name, email, password) VALUES (?, ?, ?)",
                (full_name, email, hashed_password),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return render_template("auth/register.html", error="An account with this email already exists.")
        conn.close()

        flash("Account created successfully! Sign in to launch your Security Console.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""

        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE LOWER(email)=LOWER(?)", (email,))
        user = cur.fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["user_id"]
            session["name"] = user["full_name"]
            session["email"] = user["email"]
            flash(f"Welcome back, {user['full_name']}.", "success")
            return redirect(url_for("dashboard.dashboard"))

        return render_template("auth/login.html", error="Invalid email or password.")

    return render_template("auth/login.html")


@auth_bp.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))
