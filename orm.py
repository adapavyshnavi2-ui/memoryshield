"""SQLAlchemy 2.x persistence models; SQLite by default, PostgreSQL URL supported."""
from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker
from config import settings

class Base(DeclarativeBase): pass
class MemoryRecord(Base):
    __tablename__="memory_records"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    content: Mapped[str]=mapped_column(Text,nullable=False)
    source: Mapped[str]=mapped_column(String(120),nullable=False)
    status: Mapped[str]=mapped_column(String(24),nullable=False,index=True)
    trust_score: Mapped[int]=mapped_column(Integer,nullable=False)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class AuditRecord(Base):
    __tablename__="audit_records"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    actor: Mapped[str]=mapped_column(String(120),nullable=False)
    action: Mapped[str]=mapped_column(String(120),nullable=False)
    details: Mapped[str]=mapped_column(Text,default="")
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
class UserRecord(Base):
    __tablename__="user_records"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    username: Mapped[str]=mapped_column(String(120),unique=True,index=True)
    password_hash: Mapped[str]=mapped_column(String(255),nullable=False)
    role: Mapped[str]=mapped_column(String(24),nullable=False)
    active: Mapped[bool]=mapped_column(Boolean,default=True)

engine=create_engine(settings.database_url,connect_args={"check_same_thread":False} if settings.database_url.startswith("sqlite") else {},pool_pre_ping=True)
SessionLocal=sessionmaker(bind=engine,autoflush=False,autocommit=False)
def init_orm(): Base.metadata.create_all(bind=engine)
