from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt

# Initialize the extensions without binding them to the app just yet
db = SQLAlchemy()
bcrypt = Bcrypt()