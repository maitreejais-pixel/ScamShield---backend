from pydantic import BaseModel, EmailStr

class UserCreate(BaseModel):
    name: str
    email: EmailStr
    password: str
    phone_number: str
    organization: str = None
    device_id: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str
