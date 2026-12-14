import os, time, secrets, json, re, threading
from pathlib import Path
from datetime import timedelta
from urllib.request import Request, urlopen
import psycopg
from psycopg.rows import dict_row
from flask import Flask, session, request, send_file, abort, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

app=Flask(__name__,static_folder=None)
key=os.getenv("SECRET_KEY","")
admin=os.getenv("ADMIN_PASSWORD","")
if len(key)<32 or len(admin)<16 or key==admin:
    raise RuntimeError("Set distinct SECRET_KEY (32+ characters) and ADMIN_PASSWORD (16+ characters)")
app.config.update(SECRET_KEY=key,SESSION_COOKIE_SECURE=os.getenv("LOCAL_TEST")!="1",
    SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE="Lax",MAX_CONTENT_LENGTH=48000,
    PERMANENT_SESSION_LIFETIME=timedelta(days=7))
app.config["SESSION_COOKIE_NAME"]="student_pg_v1"

def connect():
    params={k:os.getenv("DB_"+k.upper(),"").strip() for k in ("host","user","password")}
    if not all(params.values()):
        raise RuntimeError("Set DB_HOST, DB_USER and DB_PASSWORD in Render Environment")
    try:
        db=psycopg.connect(**params,dbname="postgres",port=5432,sslmode="require",
                           connect_timeout=12,row_factory=dict_row,prepare_threshold=None)
    except psycopg.Error:
        raise RuntimeError("Postgres unavailable. Check Session pooler settings and database status.") from None
    return db

with connect() as db:
    db.execute("""
    CREATE SCHEMA IF NOT EXISTS student_private;
    REVOKE ALL ON SCHEMA student_private FROM PUBLIC;
    SET LOCAL search_path TO student_private;
    CREATE TABLE IF NOT EXISTS member(id SERIAL PRIMARY KEY,name TEXT UNIQUE,hash TEXT,mentor INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS topic(id SERIAL PRIMARY KEY,parent INTEGER REFERENCES topic(id) ON DELETE CASCADE,author TEXT,role TEXT,body TEXT,ts INTEGER);
    CREATE TABLE IF NOT EXISTS msg(id SERIAL PRIMARY KEY,owner INTEGER REFERENCES member(id) ON DELETE CASCADE,staff INTEGER,body TEXT,ts INTEGER,seen INTEGER DEFAULT 0);
    CREATE INDEX IF NOT EXISTS by_owner ON msg(owner,id);
    CREATE TABLE IF NOT EXISTS usage(day TEXT,uid INTEGER,n INTEGER,PRIMARY KEY(day,uid));
    """)
limits={}
lock=threading.Lock()
def limit(k,n):
    with lock:
        minute=int(time.time()/60)
        if limits.get("minute")!=minute:
            limits.clear()
            limits["minute"]=minute
        limits[k]=limits.get(k,0)+1
        if limits[k]>n:abort(429)

@app.after_request
def secure(r):
    r.headers.update({"Cache-Control":"no-store","X-Frame-Options":"DENY","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
    return r

@app.get("/")
def home():return send_file(Path(__file__).with_name("index.html"))

def cf_account():
    return os.getenv("CF_ACCOUNT_ID","").strip()

def provider():
    if re.fullmatch(r"[a-fA-F0-9]{32}",cf_account()) and os.getenv("CF_AI_TOKEN","").strip():
        return "Cloudflare Workers AI (Google Gemma 4)"
    return ""

def ask_ai(messages):
    prompt=("Ты помощник студентов сайта «Взрослый старт». Отвечай на русском, если не просят другой язык. "
            "Предлагай конкретные шаги и примеры, уточняй недостающие условия. Не выдумывай факты. "
            "Не запрашивай личные данные. У тебя нет доступа к аккаунтам или базе. "
            "На сайте есть планировщик, подбор рецептов, тренажёр, разделы «Пауза при тревоге», «Форум» и «Поддержка». "
            "На сайте 150 рецептов. В разделе «Рецепты» можно ввести продукты через запятую и включить «Только из моих продуктов». В «Планировщике» есть календарь, привычки и таймер. Для техподдержки нужен вход. Не обещай совершать действия за студента. Не ставь диагнозы. При угрозе жизни направь в местную экстренную службу.")
    payload=dict(max_completion_tokens=850,stream=False,
                 messages=[dict(role="system",content=prompt)]+messages)
    req=Request(f"https://api.cloudflare.com/client/v4/accounts/{cf_account()}/ai/run/@cf/google/gemma-4-26b-a4b-it",data=json.dumps(payload).encode(),
        headers={"User-Agent":"VzroslyStart/1.0","Content-Type":"application/json","Authorization":"Bearer "+os.environ["CF_AI_TOKEN"].strip()})
    try:
        with urlopen(req,timeout=35) as res:
            obj=json.load(res)
    except HTTPError as exc:
        try:
            data=json.loads(exc.read(16384))
            code=str(data["errors"][0]["code"])
            if not re.fullmatch(r"[0-9]{1,9}",code):code="unknown"
        except Exception:
            code="unknown"
        app.logger.warning("CF_AI http=%s code=%s",exc.code,code)
        raise
    result=obj.get("result") or obj
    reply=result.get("response")
    if not reply and result.get("choices"):
        reply=result["choices"][0]["message"].get("content")
    if isinstance(reply,str) and reply.strip():
        return reply.strip()
    app.logger.warning("CF_AI empty_response")

@app.post("/api/<action>")
def api(action):
    if request.headers.get("X-Study")!="1" or not request.is_json:abort(403)
    p=request.get_json()
    if not isinstance(p,dict):abort(400)
    def val(k,size):
        x=p.get(k)
        if not isinstance(x,str) or not 1<=len(x.strip())<=size:abort(400)
        return x.strip()
    def number(k):
        x=p.get(k)
        if type(x)!=int or not 0<=x<2**62:abort(400)
        return x
    now=int(time.time())
    isadmin=session.get("staff")==secrets_token
    uid=session.get("uid",0)
    with connect() as db:
        db.execute("SET LOCAL search_path TO student_private")
        def rows(sql,*args):return [dict(x) for x in db.execute(sql,args)]
        u=db.execute("SELECT id,name,mentor FROM member WHERE id=%s",(uid,)).fetchone()
        name="admin" if isadmin else u["name"] if u else ""
        role="Администратор" if isadmin else "Старшекурсник" if u and u["mentor"] else "Студент" if u else "Гость"
        if action=="state":
            return dict(name=name,role=role,admin=isadmin,ai=provider())
        if action=="logout":
            session.clear()
            return dict(ok=True)
        if action in ("register","login"):
            login=val("name",28).casefold()
            password=val("password",160)
            limit(("auth",login),8)
            limit("allauth",60)
            if not re.fullmatch(r"[а-яёa-z0-9_-]{3,28}",login):abort(400)
            if action=="register":
                limit("signup",12)
                if len(password)<10 or login in ["admin","администратор","аноним","поддержка","модератор"]:abort(400)
                try:
                    new_id=db.execute("INSERT INTO member(name,hash) VALUES(%s,%s) RETURNING id",(login,generate_password_hash(password))).fetchone()["id"]
                except psycopg.errors.UniqueViolation:abort(409)
            elif login=="admin":
                if not secrets.compare_digest(password.encode(),admin.encode()):abort(401)
                session.clear()
                session["staff"]=secrets_token
                session.permanent=True
                return dict(ok=True)
            else:
                found=db.execute("SELECT * FROM member WHERE name=%s",(login,)).fetchone()
                if not found or not check_password_hash(found["hash"],password):abort(401)
                new_id=found["id"]
            session.clear()
            session["uid"]=new_id
            session.permanent=True
            return dict(ok=True)
        if action=="forum":
            result={}
            for r in rows("SELECT * FROM topic ORDER BY id"):
                if not r["parent"]:result[r["id"]]=dict(r,replies=[])
                else:result[r["parent"]]["replies"].append(r)
            return dict(items=list(result.values())[::-1])
        if action=="post":
            parent=number("parent")
            if not parent and not name:abort(401)
            limit(("post",name),12 if name else 30)
            anon=not name or p.get("anon") is True
            if parent and not db.execute("SELECT id FROM topic WHERE id=%s AND parent IS NULL FOR KEY SHARE",(parent,)).fetchone():abort(400)
            db.execute("INSERT INTO topic(parent,author,role,body,ts) VALUES(%s,%s,%s,%s,%s)",(parent or None,"Аноним" if anon else name,"" if anon else role,val("body",1400),now))
            return dict(ok=True)
        if not name:abort(401)
        if action=="delete" and isadmin:
            db.execute("DELETE FROM topic WHERE id=%s",(number("id"),))
            return dict(ok=True)
        if action=="members" and isadmin:
            return dict(items=rows("SELECT id,name,mentor FROM member ORDER BY name"))
        if action=="mentor" and isadmin:
            db.execute("UPDATE member SET mentor=1-mentor WHERE id=%s",(number("id"),))
            return dict(ok=True)
        if action=="inbox" and isadmin:
            return dict(items=rows("SELECT m.id,m.name,max(s.id) latest,count(*) FILTER (WHERE s.staff=0 AND s.seen=0) unread FROM member m JOIN msg s ON m.id=s.owner GROUP BY m.id ORDER BY latest DESC"))
        if action in ("thread","send"):
            owner=number("owner") if isadmin else uid
            if not db.execute("SELECT id FROM member WHERE id=%s",(owner,)).fetchone():abort(400)
            if action=="send":
                limit(("support",name),30)
                db.execute("INSERT INTO msg(owner,staff,body,ts) VALUES(%s,%s,%s,%s)",(owner,int(isadmin),val("body",1500),now))
            db.execute("UPDATE msg SET seen=1 WHERE owner=%s AND staff!=%s AND seen=0",(owner,int(isadmin)))
            return dict(items=rows("SELECT id,staff,body,ts FROM msg WHERE owner=%s ORDER BY id",owner))
        if action=="ai":
            if not provider():abort(503)
            limit(("ai",name),6)
            history=p.get("history",[])
            if not isinstance(history,list) or len(history)>6:abort(400)
            msgs=[]
            for x in history:
                if not isinstance(x,dict) or x.get("role") not in ["user","assistant"] or not isinstance(x.get("content"),str):abort(400)
                msgs.append({"role":x["role"],"content":x["content"][:1200]})
            msgs.append(dict(role="user",content=val("body",1500)))
            day=time.strftime("%Y-%m-%d",time.gmtime())
            db.execute("LOCK TABLE usage IN EXCLUSIVE MODE")
            db.execute("DELETE FROM usage WHERE day!=%s",(day,))
            if db.execute("SELECT coalesce(sum(n),0) AS total FROM usage").fetchone()["total"]>=int(os.getenv("AI_DAILY_LIMIT","50")):abort(429)
            db.execute("INSERT INTO usage VALUES(%s,%s,1) ON CONFLICT(day,uid) DO UPDATE SET n=usage.n+1",(day,uid))
            if db.execute("SELECT n FROM usage WHERE uid=%s",(uid,)).fetchone()["n"]>10:abort(429)
            db.commit()
            try:reply=ask_ai(msgs)
            except HTTPError as e:abort(429 if e.code==429 else 502)
            except Exception as exc:
                app.logger.warning("CF_AI exception=%s",type(exc).__name__)
                abort(502)
            if not reply:abort(502)
            return dict(reply=reply)
    abort(403)

import hmac
from urllib.error import HTTPError
secrets_token=hmac.digest(key.encode(),admin.encode(),"sha256").hex()
