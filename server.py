import os
import datetime
from flask import Flask, request, jsonify
import jwt
from dotenv import load_dotenv
import pymysql

# Load .env
load_dotenv()

# Flask setup
server = Flask(__name__)

# MySQL connection helper
def get_db_connection():
    return pymysql.connect(
        host=os.environ.get("MYSQL_HOST"),
        user=os.environ.get("MYSQL_USER"),
        password=os.environ.get("MYSQL_PASSWORD"),
        database=os.environ.get("MYSQL_DB"),
        port=int(os.environ.get("MYSQL_PORT", 3306)),
        cursorclass=pymysql.cursors.DictCursor,
    )

# Routes
@server.route("/login", methods=["POST"])
def login():
    auth = request.authorization
    if not auth:
        return "missing credentials", 401

    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("SELECT email, password FROM user WHERE email=%s", (auth.username,))
    user_row = cur.fetchone()
    cur.close()
    conn.close()

    if user_row:
        email = user_row["email"]
        password = user_row["password"]
        if auth.username != email or auth.password != password:
            return "invalid credentials", 401
        else:
            token = createJWT(auth.username, os.environ.get("JWT_SECRET"), True)
            return jsonify({"token": token})
    else:
        return "invalid credentials", 401

@server.route("/validate", methods=["POST"])
def validate():
    encoded_jwt = request.headers.get("Authorization")
    if not encoded_jwt:
        return "missing credentials", 401

    encoded_jwt = encoded_jwt.split(" ")[1]

    try:
        decoded = jwt.decode(encoded_jwt, os.environ.get("JWT_SECRET"), algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        return "token expired", 403
    except jwt.InvalidTokenError:
        return "not authorized", 403

    return jsonify(decoded), 200

# JWT helper
def createJWT(username, secret, authz):
    return jwt.encode(
        {
            "username": username,
            "exp": datetime.datetime.now(tz=datetime.timezone.utc) + datetime.timedelta(days=1),
            "iat": datetime.datetime.utcnow(),
            "admin": authz,
        },
        secret,
        algorithm="HS256",
    )

# Run
if __name__ == "__main__":
    server.run(host="0.0.0.0", port=5000)
