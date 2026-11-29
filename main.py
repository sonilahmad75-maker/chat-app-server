from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.exceptions import HTTPException
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, selectinload
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String, UniqueConstraint, func, select
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO, emit, join_room, leave_room
from flask import Flask, Response, g, jsonify, request
from dotenv import load_dotenv
from collections.abc import Callable
from typing import Any
import re
import logging
from functools import wraps
from datetime import datetime, timedelta, timezone
import os

ASYNC_MODE = os.environ.get("SOCKETIO_ASYNC_MODE", "gevent")
if ASYNC_MODE == "gevent":
    from gevent import monkey

    monkey.patch_all()


load_dotenv()


# --------------------------------------------------
# Configuration Helpers
# --------------------------------------------------

# def _normalize_database_url(url: str) -> str:
#     if url.startswith("postgres://"):
#         return url.replace("postgres://", "postgresql://", 1)
#     return url


def _parse_cors_origins() -> str | list[str]:
    raw = os.environ.get("CORS_ALLOWED_ORIGINS", "*").strip()
    if raw == "*":
        return "*"
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
TOKEN_MAX_AGE = int(
    os.environ.get("TOKEN_MAX_AGE_SECONDS", str(
        int(timedelta(days=1).total_seconds())))
)
DEFAULT_MESSAGE_LIMIT = 50
MAX_MESSAGE_LIMIT = 100


# --------------------------------------------------
# Flask, SQLAlchemy & Socket.IO Setup
# --------------------------------------------------

app = Flask(__name__)
app.logger.setLevel(logging.INFO)

secret_key = os.environ.get("SECRET_KEY")
if not secret_key:
    raise RuntimeError("SECRET_KEY environment variable is required.")

app.config["SECRET_KEY"] = secret_key
# app.config["SQLALCHEMY_DATABASE_URI"] = _normalize_database_url(
#     os.environ.get("DATABASE_URL", "sqlite:///users.db")
# )
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL",
    "sqlite:///users.db"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "pool_pre_ping": True,
    "pool_recycle": 300,
}

socketio = SocketIO(
    app,
    cors_allowed_origins=_parse_cors_origins(),
    async_mode=ASYNC_MODE,
    message_queue=os.environ.get("REDIS_URL") or None,
    ping_interval=25,
    ping_timeout=60,
)

# Maps Socket.IO session ID (sid) -> authenticated user_id
socket_users: dict[str, int] = {}


class Base(DeclarativeBase):
    pass


db = SQLAlchemy(model_class=Base)
db.init_app(app)


@app.after_request
def log_request(response: Response) -> Response:
    app.logger.info(
        "HTTP %s %s -> %s",
        request.method,
        request.path,
        response.status_code,
    )
    return response


@app.errorhandler(HTTPException)
def handle_http_exception(exc: HTTPException) -> tuple[Response, int]:
    return jsonify(error=exc.description or exc.name), exc.code or 500


@app.errorhandler(Exception)
def handle_unexpected_exception(exc: Exception) -> tuple[Response, int]:
    app.logger.exception("Unhandled server exception: %s", exc)
    return jsonify(error="Internal server error."), 500


# --------------------------------------------------
# Database Models
# --------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    email: Mapped[str] = mapped_column(
        String(255), nullable=False, unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        server_default=func.now(),
    )

    contacts: Mapped[list["Contact"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )
    messages: Mapped[list["Message"]] = relationship(
        back_populates="author",
        cascade="all, delete-orphan",
    )
    room_memberships: Mapped[list["UserRoom"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )


class Contact(db.Model):
    __tablename__ = "contacts"
    __table_args__ = (
        UniqueConstraint("user_id", "email", name="uq_user_contact_email"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        server_default=func.now(),
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    user: Mapped["User"] = relationship(back_populates="contacts")


class Room(db.Model):
    __tablename__ = "rooms"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    last_message: Mapped[str | None] = mapped_column(
        String(500), nullable=True)
    last_message_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )
    is_group: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False)
    # Enforces at most one 1-on-1 room per user pair ("dm:<low_id>:<high_id>").
    # NULL for group rooms.
    direct_key: Mapped[str | None] = mapped_column(
        String(64), nullable=True, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        server_default=func.now(),
    )

    messages: Mapped[list["Message"]] = relationship(
        back_populates="room",
        order_by="Message.id",
        cascade="all, delete-orphan",
    )
    user_memberships: Mapped[list["UserRoom"]] = relationship(
        back_populates="room",
        cascade="all, delete-orphan",
    )


class Message(db.Model):
    __tablename__ = "messages"

    __table_args__ = (
        Index("ix_messages_room_id_id", "room_id", "id"),

        Index(
            "uq_messages_author_client_message_id",
            "author_id",
            "client_message_id",
            unique=True,
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    author_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    room_id: Mapped[int] = mapped_column(
        ForeignKey("rooms.id", ondelete="CASCADE"),
        nullable=False,
    )
    message: Mapped[str] = mapped_column(String(500), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        server_default=func.now(),
    )
    client_message_id: Mapped[str | None] = mapped_column(
    String(64),
    nullable=True,
    )
    #  rel
    author: Mapped["User"] = relationship(back_populates="messages")
    room: Mapped["Room"] = relationship(back_populates="messages")


class UserRoom(db.Model):
    __tablename__ = "user_room"
    __table_args__ = (
        UniqueConstraint("user_id", "room_id", name="uq_user_room"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    room_id: Mapped[int] = mapped_column(
        ForeignKey("rooms.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    user: Mapped["User"] = relationship(back_populates="room_memberships")
    room: Mapped["Room"] = relationship(back_populates="user_memberships")


if os.environ.get("AUTO_CREATE_TABLES", "true").lower() == "true":
    with app.app_context():
        db.create_all()


# --------------------------------------------------
# Auth, Validation & Serialization Helpers
# --------------------------------------------------

def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="flutter-auth")


def _create_token(user: User) -> str:
    return _serializer().dumps({"user_id": user.id})


def _extract_bearer_token() -> str | None:
    authorization = request.headers.get("Authorization", "")
    parts = authorization.split()
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None


def _user_from_token(token: object) -> User | None:
    if not isinstance(token, str) or not token:
        return None
    try:
        payload = _serializer().loads(token, max_age=TOKEN_MAX_AGE)
    except (SignatureExpired, BadSignature):
        return None

    if not isinstance(payload, dict):
        return None

    user_id = payload.get("user_id")
    if type(user_id) is not int or user_id <= 0:
        return None

    return db.session.get(User, user_id)


def require_auth(fn: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        user = _user_from_token(_extract_bearer_token())
        if user is None:
            return jsonify(error="A valid bearer token is required."), 401
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def _json_body() -> dict[str, Any] | None:
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else None


def _normalize_email(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    email = value.strip().lower()
    if not email or len(email) > 254 or not EMAIL_REGEX.match(email):
        return None
    return email


def _is_positive_int(value: object) -> bool:
    return type(value) is int and value > 0


def _direct_room_key(user_a_id: int, user_b_id: int) -> str:
    low, high = sorted((user_a_id, user_b_id))
    return f"dm:{low}:{high}"


def _resolve_room_name(room: Room, current_user_id: int) -> str:
    if not room.is_group:
        for membership in room.user_memberships:
            if membership.user_id != current_user_id and membership.user is not None:
                return membership.user.name
    return room.name


def _user_json(user: User) -> dict[str, Any]:
    return {
        "id": user.id,
        "name": user.name,
        "email": user.email,
    }


def _message_json(
    message: Message,
    author: User | None = None,
) -> dict[str, Any]:

    msg_author = author or message.author

    return {
        "id": message.id,
        "room_id": message.room_id,
        "author": msg_author.name,
        "author_id": message.author_id,
        "message": message.message,
        "client_message_id": message.client_message_id,
        "created_at": (
            message.created_at.isoformat()
            if message.created_at is not None
            else None
        ),
    }


def _room_json(room: Room, current_user_id: int) -> dict[str, Any]:
    return {
        "id": room.id,
        "name": _resolve_room_name(room, current_user_id),
        "is_group": room.is_group,
        "last_message": room.last_message or "",
        "last_message_at": (
            room.last_message_at.isoformat() if room.last_message_at is not None else None
        ),
    }


def is_room_member(user_id: int, room_id: int) -> bool:
    stmt = select(UserRoom.id).where(
        UserRoom.user_id == user_id,
        UserRoom.room_id == room_id,
    )
    return db.session.execute(stmt).scalar_one_or_none() is not None


def _get_or_create_direct_room(
    user: User,
    receiver: User,
    custom_name: str | None = None,
) -> tuple[Room, bool]:
    key = _direct_room_key(user.id, receiver.id)

    def _fetch_by_key() -> Room | None:
        stmt = (
            select(Room)
            .where(Room.direct_key == key)
            .options(selectinload(Room.user_memberships).selectinload(UserRoom.user))
        )
        return db.session.execute(stmt).scalar_one_or_none()

    existing = _fetch_by_key()
    if existing is not None:
        return existing, False

    room = Room(
        name=custom_name or f"{user.name}-{receiver.name}",
        is_group=False,
        direct_key=key,
    )
    room.user_memberships.extend([
        UserRoom(user_id=user.id),
        UserRoom(user_id=receiver.id),
    ])
    db.session.add(room)

    try:
        db.session.commit()
    except IntegrityError:
        # Another concurrent request created the same direct room first.
        db.session.rollback()
        existing = _fetch_by_key()
        if existing is not None:
            return existing, False
        raise

    # Reload with memberships populated for clean serialization.
    created = _fetch_by_key()
    return created or room, True



def _save_and_broadcast_message(
    user: User,
    room_id: int,
    content: str,
    client_message_id: str | None = None,
) -> tuple[dict[str, Any] | None, str | None, int]:

    if not is_room_member(user.id, room_id):
        return None, "You are not a member of this room.", 403

    room = db.session.get(Room, room_id)

    if room is None:
        return None, "Room not found.", 404

    def find_existing():
        if client_message_id is None:
            return None

        return db.session.execute(
            select(Message).where(
                Message.author_id == user.id,
                Message.client_message_id == client_message_id,
            )
        ).scalar_one_or_none()

    def resolve_duplicate(existing):
        if existing is None:
            return None

        # Never allow one ID to represent different messages.
        if (
            existing.room_id != room_id
            or existing.message != content
        ):
            return (
                None,
                "This client message ID was already used.",
                409,
            )

        return (
            _message_json(existing, author=user),
            None,
            200,
        )

    # Check whether this message was already processed.
    existing = find_existing()

    duplicate_result = resolve_duplicate(existing)

    if duplicate_result is not None:
        return duplicate_result

    now = _utcnow()

    message = Message(
        author_id=user.id,
        room_id=room_id,
        message=content,
        client_message_id=client_message_id,
        created_at=now,
    )

    room.last_message = content
    room.last_message_at = now

    try:
        db.session.add(message)
        db.session.commit()

    except IntegrityError:
        db.session.rollback()

        # Another request may have inserted this ID
        # while this request was being processed.
        existing = find_existing()

        duplicate_result = resolve_duplicate(existing)

        if duplicate_result is not None:
            return duplicate_result

        app.logger.exception("Message integrity error.")

        return None, "Could not save message.", 500

    except SQLAlchemyError:
        db.session.rollback()

        app.logger.exception("Could not save message.")

        return None, "Could not save message.", 500

    payload = _message_json(message, author=user)

    # Broadcast only after the database commit succeeds.
    socketio.emit(
        "new_message",
        payload,
        to=f"chat_{room_id}",
    )

    return payload, None, 201



# --------------------------------------------------
# Health Check
# --------------------------------------------------

@app.get("/")
def health_check() -> tuple[Response, int]:
    return jsonify(status="ok", service="chat-app-server"), 200


@app.get("/health/db")
def db_health_check() -> tuple[Response, int]:
    try:
        db.session.execute(select(1))
    except SQLAlchemyError:
        app.logger.exception("Database health check failed.")
        return jsonify(status="error", database="unreachable"), 503
    return jsonify(status="ok", database="connected"), 200


# --------------------------------------------------
# Authentication Routes
# --------------------------------------------------

@app.post("/api/register")
def register() -> tuple[Response, int]:
    body = _json_body()
    if body is None:
        return jsonify(error="Request body must be a JSON object."), 400

    raw_name = body.get("name")
    raw_email = body.get("email")
    password = body.get("password")

    if not all(isinstance(v, str) for v in (raw_name, raw_email, password)):
        return jsonify(error="name, email, and password are required."), 400

    name = raw_name.strip()
    if not name or len(name) > 50:
        return jsonify(error="name must be between 1 and 50 characters."), 400

    email = _normalize_email(raw_email)
    if email is None:
        return jsonify(error="A valid email address is required."), 400

    if len(password) < 8:
        return jsonify(error="password must be at least 8 characters."), 400

    user = User(
        name=name,
        email=email,
        password_hash=generate_password_hash(password),
    )
    db.session.add(user)

    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify(error="An account with this email already exists."), 409
    except SQLAlchemyError:
        db.session.rollback()
        app.logger.exception("Could not register user.")
        return jsonify(error="Could not register user."), 500

    return jsonify(user=_user_json(user), token=_create_token(user)), 201


@app.post("/api/login")
def login() -> tuple[Response, int]:
    body = _json_body()
    if body is None:
        return jsonify(error="Request body must be a JSON object."), 400

    email = _normalize_email(body.get("email"))
    password = body.get("password")

    if email is None or not isinstance(password, str):
        return jsonify(error="Valid email and password are required."), 400

    user = db.session.execute(
        select(User).where(User.email == email)
    ).scalar_one_or_none()

    if user is None or not check_password_hash(user.password_hash, password):
        return jsonify(error="Invalid email or password."), 401

    return jsonify(user=_user_json(user), token=_create_token(user)), 200


@app.get("/api/me")
@require_auth
def me() -> tuple[Response, int]:
    return jsonify(user=_user_json(g.current_user)), 200


# --------------------------------------------------
# Rooms & Messages Routes
# --------------------------------------------------

@app.get("/api/rooms")
@require_auth
def get_rooms() -> tuple[Response, int]:
    user: User = g.current_user
    stmt = (
        select(Room)
        .join(UserRoom, UserRoom.room_id == Room.id)
        .where(UserRoom.user_id == user.id)
        .options(selectinload(Room.user_memberships).selectinload(UserRoom.user))
        .order_by(func.coalesce(Room.last_message_at, Room.created_at).desc())
    )
    rooms = db.session.execute(stmt).scalars().all()

    return jsonify(rooms=[_room_json(room, user.id) for room in rooms]), 200


@app.post("/api/rooms/create")
@require_auth
def create_room() -> tuple[Response, int]:
    user: User = g.current_user
    body = _json_body()
    if body is None:
        return jsonify(error="Request body must be a JSON object."), 400

    raw_name = body.get("name")
    if not isinstance(raw_name, str) or not (1 <= len(raw_name.strip()) <= 100):
        return jsonify(error="name must be between 1 and 100 characters."), 400
    room_name = raw_name.strip()

    is_group = bool(body.get("is_group", False))

    # Support both corrected "receiver_email" and legacy "reciver_email".
    raw_receiver = body.get("receiver_email") or body.get("reciver_email")
    receiver_email = _normalize_email(raw_receiver)
    if receiver_email is None:
        return jsonify(error="A valid receiver_email is required."), 400

    receiver = db.session.execute(
        select(User).where(User.email == receiver_email)
    ).scalar_one_or_none()
    if receiver is None:
        return jsonify(error="Recipient not found."), 404
    if receiver.id == user.id:
        return jsonify(error="You cannot create a room with yourself."), 400

    try:
        if not is_group:
            room, created = _get_or_create_direct_room(
                user, receiver, custom_name=room_name)
            return jsonify(room=_room_json(room, user.id)), (201 if created else 200)

        room = Room(name=room_name, is_group=True)
        room.user_memberships.extend([
            UserRoom(user_id=user.id),
            UserRoom(user_id=receiver.id),
        ])
        db.session.add(room)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        app.logger.exception("Could not save room.")
        return jsonify(error="Could not save room."), 500

    return jsonify(room={"id": room.id, "name": room.name, "is_group": True}), 201


@app.post("/api/create-or-get-room")
@require_auth
def create_or_get_room() -> tuple[Response, int]:
    user: User = g.current_user
    body = _json_body()
    if body is None:
        return jsonify(error="Request body must be a JSON object."), 400

    email = _normalize_email(body.get("email"))
    if email is None:
        return jsonify(error="A valid email is required."), 400

    receiver = db.session.execute(
        select(User).where(User.email == email)
    ).scalar_one_or_none()
    if receiver is None:
        return jsonify(error="User not found."), 404
    if receiver.id == user.id:
        return jsonify(error="You cannot create a room with yourself."), 400

    try:
        room, _ = _get_or_create_direct_room(user, receiver)
    except SQLAlchemyError:
        db.session.rollback()
        app.logger.exception("Could not create direct room.")
        return jsonify(error="Could not create room."), 500

    return jsonify(room_id=room.id, room=_room_json(room, user.id)), 200


@app.post("/api/send-message")
@require_auth
def send_message() -> tuple[Response, int]:
    user: User = g.current_user
    body = _json_body()
    if body is None:
        return jsonify(error="Request body must be a JSON object."), 400

    raw_message = body.get("message")
    room_id = body.get("room_id")

    if not isinstance(raw_message, str) or not (1 <= len(raw_message.strip()) <= 500):
        return jsonify(error="message must be between 1 and 500 characters."), 400
    if not _is_positive_int(room_id):
        return jsonify(error="room_id must be a positive integer."), 400

    payload, error, status = _save_and_broadcast_message(
        user, room_id, raw_message.strip())
    if error is not None:
        return jsonify(error=error), status

    return jsonify(message=payload), status


@app.get("/api/rooms/<int(signed=True):room_id>/messages")
@require_auth
def get_room_messages(room_id: int) -> tuple[Response, int]:
    user: User = g.current_user
    if room_id <= 0:
        return jsonify(error="room_id must be a positive integer."), 400
    if not is_room_member(user.id, room_id):
        return jsonify(error="You are not a member of this room."), 403

    # Optional cursor pagination: ?limit=50&before_id=120
    limit = request.args.get("limit", default=DEFAULT_MESSAGE_LIMIT, type=int)
    limit = max(1, min(limit, MAX_MESSAGE_LIMIT))
    before_id = request.args.get("before_id", type=int)

    stmt = (
        select(Message)
        .where(Message.room_id == room_id)
        .options(selectinload(Message.author))
        .order_by(Message.id.desc())
        .limit(limit + 1)
    )
    if before_id is not None and before_id > 0:
        stmt = stmt.where(Message.id < before_id)

    rows = list(db.session.execute(stmt).scalars().all())
    has_more = len(rows) > limit
    rows = rows[:limit]
    rows.reverse()  # Return oldest -> newest for chat UI rendering.

    return jsonify(
        messages=[_message_json(msg) for msg in rows],
        has_more=has_more,
    ), 200


# --------------------------------------------------
# Contacts & User Lookup Routes
# --------------------------------------------------

@app.get("/api/contacts")
@require_auth
def get_contacts() -> tuple[Response, int]:
    user: User = g.current_user
    stmt = select(Contact).where(Contact.user_id ==
                                 user.id).order_by(Contact.name.asc())
    contacts = db.session.execute(stmt).scalars().all()

    return jsonify(
        contacts=[
            {"id": c.id, "name": c.name, "email": c.email}
            for c in contacts
        ]
    ), 200


@app.post("/api/contact/create")
@require_auth
def create_contact() -> tuple[Response, int]:
    user: User = g.current_user
    body = _json_body()
    if body is None:
        return jsonify(error="Request body must be a JSON object."), 400

    raw_name = body.get("name")
    email = _normalize_email(body.get("email"))

    if not isinstance(raw_name, str) or not (1 <= len(raw_name.strip()) <= 100):
        return jsonify(error="name must be between 1 and 100 characters."), 400
    if email is None:
        return jsonify(error="A valid email address is required."), 400
    if email == user.email:
        return jsonify(error="You cannot add yourself as a contact."), 400

    contact = Contact(name=raw_name.strip(), email=email,
                      user_id=user.id)
    db.session.add(contact)

    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify(error="A contact with this email already exists."), 409
    except SQLAlchemyError:
        db.session.rollback()
        app.logger.exception("Could not save contact.")
        return jsonify(error="Could not save contact."), 500

    return jsonify(
        contact={"id": contact.id, "name": contact.name, "email": contact.email}
    ), 201


@app.post("/api/user-exists")
@require_auth
def user_exists() -> tuple[Response, int]:
    body = _json_body()
    if body is None:
        return jsonify(error="Request body must be a JSON object."), 400

    email = _normalize_email(body.get("email"))
    if email is None:
        return jsonify(error="A valid email is required."), 400

    exists = (
        db.session.execute(select(User.id).where(
            User.email == email)).scalar_one_or_none()
        is not None
    )
    return jsonify(exists=exists), 200


# --------------------------------------------------
# Socket.IO Events
# --------------------------------------------------

@socketio.on("connect")
def handle_connect(auth: Any = None) -> bool | None:
    token = auth.get("token") if isinstance(auth, dict) else None
    if token is None:
        token = _extract_bearer_token()

    user = _user_from_token(token)
    if user is None:
        app.logger.warning("Rejected unauthenticated Socket.IO connection.")
        return False

    socket_users[request.sid] = user.id
    join_room(f"user_{user.id}")
    app.logger.info("Socket.IO connected: user_id=%s sid=%s",
                    user.id, request.sid)
    emit("server_response", {
         "message": "You are connected!", "user_id": user.id})
    return None


@socketio.on("disconnect")
def handle_disconnect() -> None:
    user_id = socket_users.pop(request.sid, None)
    if user_id is not None:
        app.logger.info(
            "Socket.IO disconnected: user_id=%s sid=%s", user_id, request.sid)


@socketio.on("join_room")
def handle_join_room(data: Any) -> None:
    user_id = socket_users.get(request.sid)
    if user_id is None:
        emit("error", {"message": "You must be authenticated."})
        return

    if not isinstance(data, dict) or not _is_positive_int(data.get("room_id")):
        emit("error", {"message": "Invalid room ID."})
        return

    room_id: int = data["room_id"]
    if not is_room_member(user_id, room_id):
        emit("error", {"message": "You are not a member of this room."})
        return

    room = db.session.execute(
        select(Room)
        .where(Room.id == room_id)
        .options(selectinload(Room.user_memberships).selectinload(UserRoom.user))
    ).scalar_one_or_none()

    if room is None:
        emit("error", {"message": "Room not found."})
        return

    join_room(f"chat_{room_id}")
    emit(
        "room_joined",
        {
            "room_id": room_id,
            "room_name": _resolve_room_name(room, user_id),
            "message": "Successfully joined the room.",
        },
    )


@socketio.on("leave_room")
def handle_leave_room(data: Any) -> None:
    user_id = socket_users.get(request.sid)
    if user_id is None:
        return
    if not isinstance(data, dict) or not _is_positive_int(data.get("room_id")):
        return

    room_id: int = data["room_id"]
    leave_room(f"chat_{room_id}")
    emit("room_left", {"room_id": room_id})


@socketio.on("send_message")
def handle_send_message(data: Any) -> dict[str, Any]:

    user_id = socket_users.get(request.sid)

    user = (
        db.session.get(User, user_id)
        if user_id is not None
        else None
    )

    if user is None:
        return {
            "status": "error",
            "reason": "authentication_required",
            "error": "Authentication required.",
        }

    if not isinstance(data, dict):
        return {
            "status": "error",
            "reason": "invalid_payload",
            "error": "Message must be a JSON object.",
        }

    room_id = data.get("room_id")
    raw_message = data.get("message")
    client_message_id = data.get("client_message_id")

    if not _is_positive_int(room_id):
        return {
            "status": "error",
            "reason": "invalid_room_id",
            "error": "Invalid room ID.",
        }

    if (
        not isinstance(client_message_id, str)
        or not 1 <= len(client_message_id) <= 64
    ):
        return {
            "status": "error",
            "reason": "invalid_client_message_id",
            "error": "A valid client message ID is required.",
        }

    if not isinstance(raw_message, str) or not raw_message.strip():
        return {
            "status": "error",
            "reason": "empty_message",
            "error": "Message must not be empty.",
        }

    content = raw_message.strip()

    if len(content) > 500:
        return {
            "status": "error",
            "reason": "message_too_long",
            "error": "Message is too long.",
        }

    payload, error, result_status = _save_and_broadcast_message(
        user=user,
        room_id=room_id,
        content=content,
        client_message_id=client_message_id,
    )

    if error is not None:
        reasons = {
            403: "forbidden",
            404: "room_not_found",
            409: "idempotency_conflict",
        }

        return {
            "status": "error",
            "reason": reasons.get(result_status, "server_error"),
            "error": error,
        }

    return {
        "status": "ok",
        "message": payload,
        "duplicate": result_status == 200,
    }


if __name__ == "__main__":
    socketio.run(
        app,
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "5000")),
    )
