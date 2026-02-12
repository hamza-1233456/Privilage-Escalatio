from pydantic import BaseModel
from typing import List, Optional

class Permission(BaseModel):
    id: str
    name: str
    type: str  # e.g., "read", "write", "admin_action"

class Role(BaseModel):
    id: str
    name: str
    permissions: List[str]  # List of Permission IDs
    inherits: Optional[List[str]] = []  # List of Role IDs (Trust relationships)

class User(BaseModel):
    id: str
    username: str
    roles: List[str]  # List of Role IDs

class IAMPolicy(BaseModel):
    """
    Represents the full dataset for ingestion.
    """
    users: List[User]
    roles: List[Role]
    permissions: List[Permission]