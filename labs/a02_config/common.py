DEFAULT_CREDS = {("admin", "admin"), ("admin", "password"), ("root", "root"), ("test", "test")}

WEB = {"/index.html": "Добро пожаловать!", "/robots.txt": "Disallow: /backup/",
       "/.env": "DB_PASSWORD=Pr0d_Passw0rd!\nAPI_KEY=sk_live_demo",
       "/.git/config": "[remote \"origin\"]\n url = git@internal:corp/app.git",
       "/backup/db.sql.bak": "INSERT INTO users VALUES ('admin','S3cretAdm1n');"}

PUBLIC = {"/index.html", "/robots.txt"}
