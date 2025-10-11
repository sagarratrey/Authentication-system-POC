from flask import Flask, render_template, redirect, url_for, session, flash
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, ValidationError, Email
import bcrypt
import mysql.connector 

app = Flask(__name__)

# secret key
app.secret_key = "my-secret-key"

# my sql configuration
con = mysql.connector.connect(
    host = "localhost",
    user = "root",
    password = "@Apple44",
    database = "authentication_data"
)

class RegisterForm(FlaskForm):
    name = StringField("Name", validators=[DataRequired()])
    email = StringField("Email", validators=[DataRequired(), Email()]) 
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Register")

    def validate_email(self, field):
        cursor = con.cursor()
        cursor.execute("SELECT * FROM register WHERE email=%s", (field.data, ))
        user = cursor.fetchone()
        cursor.close()
        if user:
            raise ValidationError("Email has already been used by someone else")

class LoginForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email()]) 
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Login")

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        name = form.name.data
        email = form.email.data
        password = form.password.data

        hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

        #store into my sql database
        cursor = con.cursor()
  
        cursor.execute("INSERT INTO register (name, email, password) VALUES (%s, %s, %s);", (name, email, hashed_password))
          
        #mysql.connector.commit() --> no attribute like commit()
        con.commit()
        cursor.close()

        return redirect(url_for('login'))

    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data
        password = form.password.data

        #get data from my sql database
        cursor = con.cursor()
        cursor.execute("SELECT * FROM register WHERE email=%s;", (email,)) #used to make mail in tuple or list
        user = cursor.fetchone() 
        #mysql.connector.commit() --> no attribute like commit()
        #con.commit() --> no need to commit in login page
        cursor.close()

        if user and bcrypt.checkpw(password.encode('utf-8'), user[3].encode('utf-8')):
            session['id'] = user[0]
            return redirect(url_for('dashboard'))
        else:
            flash("login failed. Please check your email id or password.")
            return redirect(url_for('login'))


    return render_template('login.html', form=form)

@app.route('/dashboard')
def dashboard():
    if 'id' in session:
        user_id = session['id']
        cursor = con.cursor()
        cursor.execute("SELECT * FROM register WHERE id=%s", (user_id,))
        user = cursor.fetchone()
        cursor.close()
        if user:
            return render_template('dashboard.html', user=user)

    return redirect(url_for('login'))

@app.route('/logout')
def logout():
    session.pop('id', None)
    flash("User has been logged out successfully.")
    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True) 