"""Doelwit voor de demo-scan: expres kwetbare testapp ( ALLEEN lokaal gebruiken! ).

Draai met:  python -m test_target.app   (luistert op 127.0.0.1:8899)
"""
import sqlite3
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, PlainTextResponse

app = FastAPI()

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, password TEXT)")
DB.execute("INSERT INTO users (name, password) VALUES ('admin', 'geheim123')")
DB.commit()


@app.get("/", response_class=HTMLResponse)
async def home():
    return """<html><head><title>Testshop</title>
<script src="/static/jquery-1.7.2.min.js"></script></head>
<body><h1>Testshop</h1>
<a href="/product?id=1">Product</a> | <a href="/search?q=shoes">Zoeken</a> | <a href="/go?url=/">Ga</a>
<form action="/login" method="post">
<input name="user"><input name="pass" type="password"><button>Inloggen</button></form>
</body></html>"""


@app.get("/product", response_class=HTMLResponse)
async def product(id: str = "1"):
    # Kwetsbaar: reflecteert input zonder escaping -> reflected XSS
    return f"<html><body><h1>Product {id}</h1></body></html>"


@app.get("/search", response_class=HTMLResponse)
async def search(q: str = ""):
    # Kwetsbaar: string-concatenatie in SQL -> error-based SQLi
    try:
        row = DB.execute(f"SELECT name FROM users WHERE name = '{q}'").fetchone()
        return f"<html><body>Resultaten voor {q}: {row}</body></html>"
    except sqlite3.Error as exc:
        return HTMLResponse(f"<html><body>SQLite error: {exc}</body></html>", status_code=500)


@app.get("/go")
async def go(url: str = "/"):
    # Kwetsbaar: open redirect
    return RedirectResponse(url, status_code=302)


@app.post("/login")
async def login(request: Request):
    form = await request.form()
    user = form.get("user", "")
    try:
        row = DB.execute(f"SELECT * FROM users WHERE name = '{user}'").fetchone()
    except sqlite3.Error as exc:
        return PlainTextResponse(f"SQLite error: {exc}", status_code=500)
    resp = HTMLResponse(f"<html><body>Welkom {row}</body></html>" if row else "Onbekend", status_code=200)
    # Kwetsbaar: cookie zonder Secure/HttpOnly/SameSite
    resp.set_cookie("session", "abc123")
    return resp


@app.get("/robots.txt")
async def robots():
    return PlainTextResponse("User-agent: *\nDisallow: /admin\n")


@app.get("/.env")
async def env_file():
    return PlainTextResponse("DB_PASSWORD=supergeheim\nAPI_KEY=12345\n")


@app.get("/.git/HEAD")
async def git_head():
    return PlainTextResponse("ref: refs/heads/main\n")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8899)
