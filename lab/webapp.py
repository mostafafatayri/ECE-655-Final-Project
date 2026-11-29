from flask import Flask, request
app = Flask(__name__)
FORM = '<form method="post" action="/login">User <input name="user"> Pass <input name="password" type="password"><input type="submit"></form>'
@app.route("/")
def index(): return FORM
@app.route("/login", methods=["POST"])
def login(): return "Welcome " + request.form.get("user", "")
app.run(host="0.0.0.0", port=80)