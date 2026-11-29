from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.security import create_access_token
from app.db.session import get_db
from app.deps import get_token_payload
from app.schemas.auth import LoginRequest, Token
from app.schemas.response import ApiResponse
from app.schemas.user import UserCreate, UserOut
from app.services.auth_service import authenticate_user, register_user, revoke_token

router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post("/register", response_model=ApiResponse[UserOut], status_code=201)
def register(data: UserCreate, db: Session = Depends(get_db)):
    user = register_user(db, data)
    return ApiResponse[UserOut](
        message="User registered successfully",
        data=UserOut.model_validate(user),
    )


@router.post("/login", response_model=ApiResponse[Token])
def login(data: LoginRequest, db: Session = Depends(get_db)):
    user = authenticate_user(db, data.email, data.password)
    token = Token(access_token=create_access_token(str(user.id)))
    return ApiResponse[Token](message="Login successful", data=token)


@router.post("/logout", response_model=ApiResponse[None])
def logout(payload: dict = Depends(get_token_payload), db: Session = Depends(get_db)):
    revoke_token(db, payload)
    return ApiResponse[None](message="Logged out successfully")