from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.deps import get_current_user, require_role
from app.models.user import User, UserRole
from app.schemas.response import ApiResponse
from app.schemas.user import PasswordChange, UserOut, UserUpdate
from app.services.user_service import (
    change_password,
    delete_user,
    get_user_by_id,
    update_user,
)

router = APIRouter(prefix="/users", tags=["Users"])


def _user_response(user: User, message: str) -> ApiResponse[UserOut]:
    return ApiResponse[UserOut](message=message, data=UserOut.model_validate(user))


@router.get("/me", response_model=ApiResponse[UserOut])
def read_current_user(current_user: User = Depends(get_current_user)):
    return _user_response(current_user, "Current user fetched successfully")


@router.put("/me", response_model=ApiResponse[UserOut])
def update_current_user(
    data: UserUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    user = update_user(db, current_user, data)
    return _user_response(user, "User updated successfully")


@router.patch("/me/password", response_model=ApiResponse[None])
def change_current_user_password(
    data: PasswordChange,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    change_password(db, current_user, data)
    return ApiResponse[None](message="Password changed successfully")


@router.delete("/me", response_model=ApiResponse[None])
def delete_current_user(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    delete_user(db, current_user)
    return ApiResponse[None](message="Account deleted successfully")


@router.get("/admin-only", response_model=ApiResponse[None])
def admin_only(current_user: User = Depends(require_role(UserRole.admin))):
    return ApiResponse[None](message=f"Hello admin {current_user.full_name}")


# لازم يكون بعد /me و/admin-only، عشان الـ path المتغير ما يلتقطهمش
@router.get("/{user_id}", response_model=ApiResponse[UserOut])
def read_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.role != UserRole.admin and current_user.id != user_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not enough permissions")
    return _user_response(get_user_by_id(db, user_id), "User fetched successfully")