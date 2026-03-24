from fastapi import FastAPI, Depends, HTTPException, status, Header
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine, Column, Integer, String, DateTime, ForeignKey, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship, Session
from pydantic import BaseModel
from datetime import datetime, timedelta
from passlib.context import CryptContext
from jose import JWTError, jwt
import os
from typing import Optional, List

# Configuration
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./voting.db")
SECRET_KEY = os.getenv("SECRET_KEY", "VotifySecretKey")
ALGORITHM = "HS256"

# Setup FastAPI
app = FastAPI(title="Online Voting System API")

# CORS
# In production, you should specify the allowed origins
allowed_origins = os.getenv("ALLOWED_ORIGINS", "*").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Database
if DATABASE_URL.startswith("sqlite"):
    engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
else:
    engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# Security
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Models
class User(Base):
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    polls = relationship("Poll", back_populates="creator")
    votes = relationship("Vote", back_populates="voter")

class Poll(Base):
    __tablename__ = "polls"
    
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, index=True)
    description = Column(String)
    creator_id = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime, default=datetime.utcnow)
    start_time = Column(DateTime, default=datetime.utcnow)
    end_time = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)
    
    creator = relationship("User", back_populates="polls")
    options = relationship("Option", back_populates="poll", cascade="all, delete-orphan")
    votes = relationship("Vote", back_populates="poll", cascade="all, delete-orphan")

class Option(Base):
    __tablename__ = "options"
    
    id = Column(Integer, primary_key=True, index=True)
    poll_id = Column(Integer, ForeignKey("polls.id"))
    text = Column(String)
    
    poll = relationship("Poll", back_populates="options")
    votes = relationship("Vote", back_populates="option")

class Vote(Base):
    __tablename__ = "votes"
    
    id = Column(Integer, primary_key=True, index=True)
    poll_id = Column(Integer, ForeignKey("polls.id"))
    option_id = Column(Integer, ForeignKey("options.id"))
    user_id = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime, default=datetime.utcnow)
    
    poll = relationship("Poll", back_populates="votes")
    option = relationship("Option", back_populates="votes")
    voter = relationship("User", back_populates="votes")

# Pydantic Schemas
class UserCreate(BaseModel):
    username: str
    email: str
    password: str

class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    created_at: datetime
    
    class Config:
        from_attributes = True

class OptionBase(BaseModel):
    text: str

class OptionCreate(OptionBase):
    pass

class OptionResponse(OptionBase):
    id: int
    vote_count: int = 0
    
    class Config:
        from_attributes = True

class PollCreate(BaseModel):
    title: str
    description: str
    options: List[str]
    end_time: Optional[datetime] = None

class PollResponse(BaseModel):
    id: int
    title: str
    description: str
    creator_id: int
    created_at: datetime
    start_time: datetime
    end_time: Optional[datetime]
    is_active: bool
    options: List[OptionResponse]
    
    class Config:
        from_attributes = True

class VoteCreate(BaseModel):
    option_id: int

def get_token_from_header(authorization: Optional[str] = Header(None)) -> str:
    if not authorization:
        raise HTTPException(status_code=401, detail="Authorization header missing")
    
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Invalid authorization header")
    
    return parts[1]

def verify_token(token: str = Depends(get_token_from_header)) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: int = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Invalid token")
        return {"user_id": user_id}
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(hours=24)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

# Routes
@app.post("/api/auth/signup", response_model=UserResponse)
def signup(user: UserCreate, db: Session = Depends(get_db)):
    db_user = db.query(User).filter(User.email == user.email).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    db_user = db.query(User).filter(User.username == user.username).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Username already taken")
    
    hashed_password = pwd_context.hash(user.password)
    db_user = User(username=user.username, email=user.email, hashed_password=hashed_password)
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

@app.post("/api/auth/login")
def login(email: str, password: str, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == email).first()
    if not user or not pwd_context.verify(password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    access_token = create_access_token(data={"sub": user.id})
    return {"access_token": access_token, "token_type": "bearer", "user": user}

@app.get("/api/polls", response_model=List[PollResponse])
def get_polls(db: Session = Depends(get_db)):
    polls = db.query(Poll).all()
    for poll in polls:
        if poll.end_time and poll.end_time < datetime.utcnow():
            poll.is_active = False
    return polls

@app.post("/api/polls", response_model=PollResponse)
def create_poll(poll: PollCreate, current_user: dict = Depends(verify_token), db: Session = Depends(get_db)):
    db_poll = Poll(
        title=poll.title,
        description=poll.description,
        creator_id=current_user["user_id"],
        end_time=poll.end_time
    )
    db.add(db_poll)
    db.commit()
    db.refresh(db_poll)
    
    for option_text in poll.options:
        db_option = Option(poll_id=db_poll.id, text=option_text)
        db.add(db_option)
    db.commit()
    
    db.refresh(db_poll)
    return db_poll

@app.get("/api/polls/{poll_id}", response_model=PollResponse)
def get_poll(poll_id: int, db: Session = Depends(get_db)):
    poll = db.query(Poll).filter(Poll.id == poll_id).first()
    if not poll:
        raise HTTPException(status_code=404, detail="Poll not found")
    
    if poll.end_time and poll.end_time < datetime.utcnow():
        poll.is_active = False
    
    return poll

@app.post("/api/polls/{poll_id}/vote")
def vote(poll_id: int, vote: VoteCreate, current_user: dict = Depends(verify_token), db: Session = Depends(get_db)):
    poll = db.query(Poll).filter(Poll.id == poll_id).first()
    if not poll:
        raise HTTPException(status_code=404, detail="Poll not found")
    
    if not poll.is_active or (poll.end_time and poll.end_time < datetime.utcnow()):
        raise HTTPException(status_code=400, detail="Poll is not active")
    
    existing_vote = db.query(Vote).filter(
        Vote.poll_id == poll_id,
        Vote.user_id == current_user["user_id"]
    ).first()
    if existing_vote:
        raise HTTPException(status_code=400, detail="You have already voted on this poll")
    
    option = db.query(Option).filter(Option.id == vote.option_id, Option.poll_id == poll_id).first()
    if not option:
        raise HTTPException(status_code=404, detail="Option not found")
    
    db_vote = Vote(poll_id=poll_id, option_id=vote.option_id, user_id=current_user["user_id"])
    db.add(db_vote)
    db.commit()
    
    return {"message": "Vote recorded successfully"}

@app.get("/api/polls/{poll_id}/results")
def get_results(poll_id: int, db: Session = Depends(get_db)):
    poll = db.query(Poll).filter(Poll.id == poll_id).first()
    if not poll:
        raise HTTPException(status_code=404, detail="Poll not found")
    
    results = []
    total_votes = db.query(Vote).filter(Vote.poll_id == poll_id).count()
    
    for option in poll.options:
        vote_count = db.query(Vote).filter(Vote.option_id == option.id).count()
        percentage = (vote_count / total_votes * 100) if total_votes > 0 else 0
        results.append({
            "option_id": option.id,
            "option_text": option.text,
            "vote_count": vote_count,
            "percentage": round(percentage, 2)
        })
    
    return {"poll_id": poll_id, "total_votes": total_votes, "results": results}

@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)