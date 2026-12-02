import sqlite3
import unittest

from employee_search import (
    AccessDenied,
    AuthenticationRequired,
    Employee,
    EmployeeSearchUnavailable,
    InvalidSearchInput,
    Principal,
    search_employees,
)


class EmployeeSearchTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute(
            "CREATE TABLE employees "
            "(name TEXT NOT NULL, business_email TEXT NOT NULL, department_id TEXT NOT NULL)"
        )
        self.db.executemany(
            "INSERT INTO employees VALUES (?, ?, ?)",
            [
                ("山田 太郎", "taro@example.test", "dept-a"),
                ("山田 花子", "hanako@example.test", "dept-a"),
                ("山田 次郎", "jiro@example.test", "dept-b"),
            ],
        )
        self.principal = Principal("user-1", True, "employee")
        self.authorizer = lambda _principal: "dept-a"

    def tearDown(self):
        self.db.close()

    def test_scopes_results_to_authorized_department_and_returns_only_allowed_fields(self):
        results = search_employees(
            self.db, self.principal, "山田", 100, self.authorizer
        )
        self.assertEqual(
            results,
            [
                Employee("山田 太郎", "taro@example.test"),
                Employee("山田 花子", "hanako@example.test"),
            ],
        )
        self.assertTrue(all(set(result.__dict__) == {"name", "business_email"} for result in results))

    def test_no_matches_returns_empty_list(self):
        self.assertEqual(
            search_employees(self.db, self.principal, "存在しない名前", 10, self.authorizer),
            [],
        )

    def test_invalid_input_is_distinct(self):
        for search_name, limit in [("", 10), ("山田", 0), ("山田", 101), ("山田", True)]:
            with self.subTest(search_name=search_name, limit=limit):
                with self.assertRaises(InvalidSearchInput):
                    search_employees(
                        self.db, self.principal, search_name, limit, self.authorizer
                    )

    def test_login_and_authorization_failures_are_distinct(self):
        with self.assertRaises(AuthenticationRequired):
            search_employees(
                self.db, Principal("user-1", False, "employee"), "山田", 10, self.authorizer
            )
        with self.assertRaises(AccessDenied):
            search_employees(
                self.db, Principal("user-1", True, "employee"), "山田", 10,
                lambda _principal: (_ for _ in ()).throw(AccessDenied()),
            )

    def test_database_failure_is_distinct(self):
        self.db.close()
        with self.assertRaises(EmployeeSearchUnavailable):
            search_employees(self.db, self.principal, "山田", 10, self.authorizer)


if __name__ == "__main__":
    unittest.main()
