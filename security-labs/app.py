import os
from flask import Flask, request, render_template, make_response
from jinja2 import ChoiceLoader, FileSystemLoader

from labs import LABS, GROUPS
from state import reset_state
from viewutil import code_context

BASE = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
# Шаблоны лаб лежат рядом с кодом лабы: labs/<лаба>/templates/{vulnerable,safe}/<пример>.html
app.jinja_loader = ChoiceLoader([FileSystemLoader(os.path.join(BASE, "templates")),
                                 FileSystemLoader(os.path.join(BASE, "labs"))])


@app.context_processor
def nav():
    return dict(nav_labs=[(k, g[0].split(" ")[0]) for k, g in GROUPS.items()])


@app.route("/")
def index():
    return render_template("index.html", groups=GROUPS, labs=LABS)


@app.route("/g/<slug>")
def group_page(slug):
    if slug not in GROUPS:
        return render_template("message.html", title="Не найдено", text=""), 404
    return render_template("group.html", slug=slug, g=GROUPS[slug], labs=LABS)


@app.route("/reset")
def reset():
    reset_state()
    return render_template("message.html", title="Состояние сброшено", text="Данные возвращены к исходным.")


@app.route("/<lab>/")
def lab_page(lab):
    if lab not in LABS:
        return render_template("message.html", title="Не найдено", text=""), 404
    return render_template("lab.html", lab=lab, L=LABS[lab])


@app.route("/<lab>/<exid>", methods=["GET", "POST"])
def example(lab, exid):
    safe = exid.endswith("-safe")
    base = exid[:-5] if safe else exid
    L = LABS.get(lab)
    e = next((x for x in L["examples"] if x["id"] == base), None) if L else None
    if not e:
        return render_template("message.html", title="Не найдено", text=""), 404

    mode = "safe" if safe else "vulnerable"
    handler = getattr(L[mode], base)                      # бэкенд: labs/<лаба>/<mode>.py
    try:
        res = handler(request.values)
    except (ValueError, KeyError):
        res = dict(out="400: некорректные параметры запроса", status=400)
    fragment = render_template(f"{lab}/templates/{mode}/{base}.html", **res)   # шаблон ответа

    fields = [(n, l, d(safe) if callable(d) else d) for n, l, d in e["fields"]]
    other = f"/{lab}/{base}" if safe else f"/{lab}/{base}-safe"
    r = make_response(render_template("example.html", lab=lab, e=e, safe=safe, other=other,
                                      fields=fields, vals=request.values, fragment=fragment, T=L,
                                      **code_context(L, lab, base)),
                      res.get("status", 200))
    for k, x in res.get("headers", {}).items():
        r.headers[k] = x
    if res.get("csp"):
        r.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; object-src 'none'"
    if res.get("cookie"):
        n, val, kw = res["cookie"]
        r.set_cookie(n, val, **kw)
    return r


if __name__ == "__main__":
    reset_state()
    app.run(host="127.0.0.1", port=5000, debug=False)
