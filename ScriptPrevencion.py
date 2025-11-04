import os
from flask import Flask, request, render_template_string, redirect, url_for, flash
from flask_wtf import FlaskForm, CSRFProtect
from wtforms import StringField, PasswordField
from wtforms.validators import DataRequired, Length, Email
from werkzeug.security import generate_password_hash, check_password_hash
from flask_sqlalchemy import SQLAlchemy
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# Configuración básica (en producción usar variables de entorno y un vault)
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY', 'CAMBIAR_EN_PRODUCCION')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URI', 'sqlite:///users.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Protecciones
csrf = CSRFProtect(app)  # evita CSRF en formularios
db = SQLAlchemy(app)     # usar ORM evita construir SQL manualmente
limiter = Limiter(app, key_func=get_remote_address, default_limits=["5 per minute"])  # rate limit simple

# Modelo de usuario - usa ORM (no concatenar SQL manualmente)
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    # En producción añadir campos como 'is_active', 'roles', 'last_login', etc.

# Form seguro con validación por safelisting mínima
class LoginForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired(), Length(max=255), Email()])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=8, max=128)])

# Plantilla mínima (usar templates separados en producción)
LOGIN_HTML = """
<form method="post">
  {{ form.hidden_tag() }}
  <label>Email</label>{{ form.email() }}<br>
  <label>Password</label>{{ form.password() }}<br>
  <button type="submit">Ingresar</button>
</form>
"""

# Ruta de login con limitador (protege contra bruteforce) y sin exponer errores detallados
@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per 10 minutes")
def login():
    form = LoginForm()
    if form.validate_on_submit():
        # Búsqueda segura vía ORM (evita inyección)
        user = User.query.filter_by(email=form.email.data).first()
        # Comparación de hash (no almacenar ni comparar contraseñas en claro)
        if user and check_password_hash(user.password_hash, form.password.data):
            # Aquí establecer sesión segura (Flask-Login recomendado en apps reales)
            flash('Login exitoso', 'success')
            return redirect(url_for('protected'))
        else:
            # Mensaje genérico para no filtrar información al atacante
            flash('Credenciales inválidas', 'error')
    return render_template_string(LOGIN_HTML, form=form)

@app.route('/protected')
def protected():
    return "Área protegida (solo para usuarios autenticados)"

# Ejemplo de creación de usuario (solo para demostración; en producción, registro con verificación)
def create_demo_user():
    db.create_all()
    if not User.query.filter_by(email='demo@empresa.com').first():
        pwd = generate_password_hash('S3guraPassw0rd!')  # hashing seguro (werkzeug) o bcrypt
        u = User(email='demo@empresa.com', password_hash=pwd)
        db.session.add(u)
        db.session.commit()

if __name__ == '__main__':
    create_demo_user()
    app.run(debug=False)  # nunca ejecutar debug=True en producción
