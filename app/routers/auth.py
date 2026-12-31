from typing import Annotated

import jwt
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm

from app.schemas.auth import RefreshRequest, RegisterRequest, TokenPair, UserOut
from app.services import security

router = APIRouter(tags=["auth"])

# Fake database: username -> hashed password. Resets when the server restarts.
# Swap for a real DB (SQLModel/SQLAlchemy) once the JWT part makes sense.
fake_users: dict[str, str] = {}

# Tells FastAPI to read "Authorization: Bearer <token>" and enables the
# "Authorize" button in /docs. tokenUrl is where /docs sends the login form.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login")


def get_current_user(token: Annotated[str, Depends(oauth2_scheme)]) -> str:
    """Dependency: put it on any route to make that route require a valid access token."""
    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired token",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        username = security.decode_token(token, expected_type="access")
    except jwt.PyJWTError:  # bad signature, expired, malformed, wrong type...
        raise unauthorized
    if username not in fake_users:
        raise unauthorized
    return username


@router.post("/register", response_model=UserOut, status_code=201)
def register(body: RegisterRequest):
    if body.username in fake_users:
        raise HTTPException(status_code=409, detail="Username taken")
    fake_users[body.username] = security.hash_password(body.password)
    return UserOut(username=body.username)


@router.post("/login", response_model=TokenPair)
def login(form: Annotated[OAuth2PasswordRequestForm, Depends()]):
    # Form fields (not JSON) because that's the OAuth2 standard /docs expects.
    hashed = fake_users.get(form.username)
    if hashed is None or not security.verify_password(form.password, hashed):
        # Same message for both cases, so attackers can't discover valid usernames.
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    return TokenPair(
        access_token=security.create_access_token(form.username),
        refresh_token=security.create_refresh_token(form.username),
    )


@router.post("/refresh", response_model=TokenPair)
def refresh(body: RefreshRequest):
    try:
        username = security.decode_token(body.refresh_token, expected_type="refresh")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")
    if username not in fake_users:
        raise HTTPException(status_code=401, detail="Unknown user")
    return TokenPair(
        access_token=security.create_access_token(username),
        refresh_token=security.create_refresh_token(username),
    )


@router.get("/me", response_model=UserOut)
def me(username: Annotated[str, Depends(get_current_user)]):
    return UserOut(username=username)
