from app import create_app
from app.extensions import db, bcrypt
from app.models import User

# Create an app instance so the database has a context to run inside.
app = create_app()

def seed_database():
    with app.app_context():
        # 1. Create the database tables
        db.create_all()
        print("Database tables created successfully.")

        # 2. Check if users already exist to avoid duplicates
        if User.query.first():
            print("Database is already populated. Exiting.")
            return

        # 3. Securely hash the passwords using Bcrypt
        hashed_pw_sec = bcrypt.generate_password_hash("password123").decode('utf-8')
        hashed_pw_comp = bcrypt.generate_password_hash("password123").decode('utf-8')

        # 4. Create the two Demo Users
        user1 = User(
            username="security", 
            password_hash=hashed_pw_sec, 
            role="Security_Engineer", 
            name="SecOps Lead"
        )
        user2 = User(
            username="compliance", 
            password_hash=hashed_pw_comp, 
            role="Compliance_Officer", 
            name="GRC Director"
        )

        # 5. Save to the SQLite database
        db.session.add(user1)
        db.session.add(user2)
        db.session.commit()

        print("Secure IAM Users injected into the database!")
        print(f"Stored Hash Example: {hashed_pw_sec}")

if __name__ == '__main__':
    seed_database()