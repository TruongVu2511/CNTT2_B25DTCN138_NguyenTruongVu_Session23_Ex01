from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, HTTPException, status

from fastapi.security import OAuth2PasswordBearer

from jose import jwt

 

app = FastAPI()

 

SECRET_KEY = "training-secret-key"

ALGORITHM = "HS256"

 

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

 

USERS = {

    "alice": {

        "username": "alice",

        "full_name": "Alice Nguyen",

        "role": "user",

        "is_active": True,

    },

    "bob": {

        "username": "bob",

        "full_name": "Bob Tran",

        "role": "user",

        "is_active": False,

    },

}

 

 

@app.get("/issue-token/{username}")

def issue_token(username: str, expired: bool = False):

    if username not in USERS:

        raise HTTPException(status_code=404, detail="User not found")

 

    expires_at = datetime.now(timezone.utc) + timedelta(

        minutes=-5 if expired else 30

    )

 

    token = jwt.encode(

        {

            "sub": username,

            "exp": expires_at,

        },

        SECRET_KEY,

        algorithm=ALGORITHM,

    )

 

    return {

        "access_token": token,

        "token_type": "bearer",

    }

 

 
def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token đã hết hạn",
        )
    except jwt.JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không hợp lệ",
        )

    username = payload.get("sub")
    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không chứa sub",
        )

    user = USERS.get(username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User không tồn tại",
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tài khoản đã bị khóa",
        )

    return user

@app.get("/users/me")

def read_current_user(current_user: dict = Depends(get_current_user)):

    return current_user



# Phần 1. Phát hiện lỗi
#  Dòng code gây lỗi
# python
# payload = jwt.get_unverified_claims(token)
# Đây là dòng nguy hiểm vì chỉ đọc payload mà không kiểm tra chữ ký và không kiểm tra hạn sử dụng.

# Vì sao không an toàn
# Không kiểm tra chữ ký → người dùng có thể sửa nội dung token (ví dụ đổi "sub": "alice" thành "sub": "bob") mà vẫn dùng được.

# Không kiểm tra thời hạn (exp) → token hết hạn vẫn được chấp nhận.

# Không kiểm tra trạng thái user → tài khoản bị khóa vẫn truy cập được.

#  Test case
# Token hợp lệ

# Input: /issue-token/alice

# Mong đợi: 200 OK → trả về thông tin Alice.

# Thực tế: 200 OK 

# Token hết hạn

# Input: /issue-token/alice?expired=true

# Mong đợi: 401 Unauthorized

# Thực tế: 200 OK 

# Tài khoản bị khóa

# Input: /issue-token/bob

# Mong đợi: 403 Forbidden

# Thực tế: 200 OK 

# Token bị chỉnh sửa

# Input: token sửa "sub": "alice" thành "sub": "bob"

# Mong đợi: 401 Unauthorized

# Thực tế: 200 OK 