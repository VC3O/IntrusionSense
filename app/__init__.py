from flask import Flask
from .extensions import db, bcrypt

def create_app():
    app = Flask(__name__)
    
    # --- SECURITY & DATABASE CONFIGURATION ---
    app.config['SECRET_KEY'] = 'dev-secret-key-for-intrusionsense'
    # This creates a file named 'intrusionsense.db' in an 'instance' folder
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///intrusionsense.db'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    # Bind the extensions to the application
    db.init_app(app)
    bcrypt.init_app(app)

    # Register the routes inside the app context
    with app.app_context():
        from . import routes

    return app