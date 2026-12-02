"""SQLite-backed employee search scoped to the caller's authorized department.

The authentication middleware and department authorizer are application-specific.
Do not accept a department ID from the caller: derive it on the server for every
search. This module deliberately does not log search terms or employee data.
"""

from __future__ import annotations

from dataclasses import dataclass
import sqlite3
from typing import Callable


class EmployeeSearchError(Exception):
    """Base class for employee search errors."""


class InvalidSearchInput(EmployeeSearchError, ValueError):
    """The search name or result limit is invalid."""


class AuthenticationRequired(EmployeeSearchError):
    """The caller is not logged in."""


class AccessDenied(EmployeeSearchError):
    """The caller is not authorized to search employees."""


class EmployeeSearchUnavailable(EmployeeSearchError):
    """Authorization or database operation failed unexpectedly."""


@dataclass(frozen=True)
class Principal:
    """Identity supplied by trusted server-side authentication middleware."""

    user_id: str
    is_authenticated: bool
    role: str


@dataclass(frozen=True)
class Employee:
    """The only fields exposed by a successful search result."""

    name: str
    business_email: str


DepartmentAuthorizer = Callable[[Principal], str]


def search_employees(
    connection: sqlite3.Connection,
    principal: Principal,
    search_name: str,
    limit: int,
    authorized_department_id: DepartmentAuthorizer,
) -> list[Employee]:
    """Search employees by name within the caller's server-authorized department.

    Args:
        connection: An application-managed SQLite connection.
        principal: Authenticated identity from trusted middleware.
        search_name: Name fragment to match (1-100 characters after trimming).
        limit: Maximum number of results, from 1 through 100.
        authorized_department_id: Server-side authorization function. It must
            raise AccessDenied when the caller has no department access.

    Returns:
        A list containing only employee names and business email addresses.
        No matches are represented by an empty list.

    Raises:
        AuthenticationRequired: The principal is not authenticated.
        AccessDenied: The caller is not an authorized general employee.
        InvalidSearchInput: The search name or limit is invalid.
        EmployeeSearchUnavailable: Authorization or database access failed.
    """
    if not isinstance(principal, Principal) or not principal.is_authenticated:
        raise AuthenticationRequired("Login is required")
    if principal.role != "employee":
        raise AccessDenied("Employee search is not permitted")

    if not isinstance(search_name, str):
        raise InvalidSearchInput("Search name must be text")
    search_name = search_name.strip()
    if not 1 <= len(search_name) <= 100:
        raise InvalidSearchInput("Search name must contain 1 to 100 characters")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise InvalidSearchInput("Limit must be an integer from 1 to 100")

    try:
        # Never take this scope from user-controlled request data.
        department_id = authorized_department_id(principal)
        if not isinstance(department_id, str) or not department_id:
            raise AccessDenied("No authorized department")
    except AccessDenied:
        raise
    except Exception as exc:
        # Avoid including exception details, which may contain personal data.
        raise EmployeeSearchUnavailable("Employee search is unavailable") from exc

    # Treat SQL LIKE wildcard characters in the input as literal characters.
    escaped_name = (
        search_name.replace("!", "!!")
        .replace("%", "!%")
        .replace("_", "!_")
    )
    try:
        rows = connection.execute(
            """
            SELECT name, business_email
            FROM employees
            WHERE department_id = ?
              AND name LIKE ? ESCAPE '!'
            ORDER BY name
            LIMIT ?
            """,
            (department_id, f"%{escaped_name}%", limit),
        ).fetchall()
    except sqlite3.Error as exc:
        # Do not log or return the search term, query parameters, or raw DB error.
        raise EmployeeSearchUnavailable("Employee search is unavailable") from exc

    return [Employee(name=row[0], business_email=row[1]) for row in rows]
