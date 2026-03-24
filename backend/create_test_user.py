from main import SessionLocal, User, pwd_context
from datetime import datetime

def create_user():
    db = SessionLocal()
    try:
        # Check if user already exists
        user = db.query(User).filter(User.email == "test@example.com").first()
        if user:
            print("User test@example.com already exists.")
            return

        password = "Password123"
        print(f"Hashing password: {password}")
        hashed_password = pwd_context.hash(password)
        new_user = User(
            username="testuser",
            email="test@example.com",
            hashed_password=hashed_password,
            created_at=datetime.utcnow()
        )
        db.add(new_user)
        db.commit()
        print("Test user created successfully!")
        print("Email: test@example.com")
        print("Password: password123")
    finally:
        db.close()

if __name__ == "__main__":
    create_user()