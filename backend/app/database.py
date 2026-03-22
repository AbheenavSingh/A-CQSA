from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from .models import Base

# MySQL Connection
SQLALCHEMY_DATABASE_URL = "mysql+pymysql://root:mysql123@localhost:3306/acqsa_db"

engine = create_engine(SQLALCHEMY_DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def init_db():
    Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
