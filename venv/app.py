from flask import Flask, request, jsonify
from flask_mysqldb import MySQL
import bcrypt
import jwt
import datetime
from config import MySQLConfig

app = Flask(__name__)

# Configure MySQL
app.config.from_object(MySQLConfig)
mysql = MySQL(app)

# Secret key for JWT — generate dynamically if not present
import os
app.config['SECRET_KEY'] = os.urandom(24)  # ✅ creates random secret key each run


# ---------------------------
# User Registration
# ---------------------------
@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({'message': 'Username and password required!'}), 400

    hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

    cursor = mysql.connection.cursor()
    cursor.execute("INSERT INTO users (username, password) VALUES (%s, %s)", (username, hashed_pw))
    mysql.connection.commit()
    cursor.close()

    return jsonify({'message': 'User registered successfully!'}), 201


# ---------------------------
# User Login + Token Creation
# ---------------------------
@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username')
    password = data.get('password').encode('utf-8')

    cursor = mysql.connection.cursor()
    cursor.execute("SELECT * FROM users WHERE username = %s", (username,))
    user = cursor.fetchone()
    cursor.close()

    if not user:
        return jsonify({'message': 'User not found'}), 404

    if bcrypt.checkpw(password, user[2].encode('utf-8')):
        token = jwt.encode({
            'user_id': user[0],
            'username': username,
            'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=60)
        }, app.config['SECRET_KEY'], algorithm='HS256')

        return jsonify({'token': token}), 200

    return jsonify({'message': 'Invalid credentials'}), 401


# ---------------------------
# Token Verification Function
# ---------------------------
def token_required(func):
    def wrapper(*args, **kwargs):
        token = request.headers.get('Authorization')
        if not token:
            return jsonify({'message': 'Token missing!'}), 403
        try:
            decoded = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            request.user_id = decoded['user_id']
        except jwt.ExpiredSignatureError:
            return jsonify({'message': 'Token expired!'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'message': 'Invalid token!'}), 401
        return func(*args, **kwargs)
    wrapper.__name__ = func.__name__
    return wrapper


# ---------------------------
# CREATE (Add data)
# ---------------------------
@app.route('/data', methods=['POST'])
@token_required
def create_data():
    data = request.get_json()
    content = data.get('content')

    cursor = mysql.connection.cursor()
    cursor.execute("INSERT INTO data (user_id, content) VALUES (%s, %s)", (request.user_id, content))
    mysql.connection.commit()
    cursor.close()

    return jsonify({'message': 'Data added successfully!'})


# ---------------------------
# READ (Fetch all user data)
# ---------------------------
@app.route('/data', methods=['GET'])
@token_required
def read_data():
    cursor = mysql.connection.cursor()
    cursor.execute("SELECT id, content FROM data WHERE user_id = %s", (request.user_id,))
    records = cursor.fetchall()
    cursor.close()

    result = [{'id': r[0], 'content': r[1]} for r in records]
    return jsonify(result)


# ---------------------------
# UPDATE (Edit user data)
# ---------------------------
@app.route('/data/<int:data_id>', methods=['PUT'])
@token_required
def update_data(data_id):
    data = request.get_json()
    content = data.get('content')

    cursor = mysql.connection.cursor()
    cursor.execute("UPDATE data SET content=%s WHERE id=%s AND user_id=%s", (content, data_id, request.user_id))
    mysql.connection.commit()
    cursor.close()

    return jsonify({'message': 'Data updated successfully!'})


# ---------------------------
# DELETE (Remove data)
# ---------------------------
@app.route('/data/<int:data_id>', methods=['DELETE'])
@token_required
def delete_data(data_id):
    cursor = mysql.connection.cursor()
    cursor.execute("DELETE FROM data WHERE id=%s AND user_id=%s", (data_id, request.user_id))
    mysql.connection.commit()
    cursor.close()

    return jsonify({'message': 'Data deleted successfully!'})


# ---------------------------
# Run App
# ---------------------------
if __name__ == '__main__':
    app.run(debug=True)
