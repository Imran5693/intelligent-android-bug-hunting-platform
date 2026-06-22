import os
import tempfile
import unittest


class AppTestCase(unittest.TestCase):
    def setUp(self):
        handle, self.path = tempfile.mkstemp(suffix=".db")
        os.close(handle)
        os.environ["DATABASE_PATH"] = self.path
        import database

        database.DB_PATH = database.Path(self.path)
        from app import create_app

        self.app = create_app({"TESTING": True, "SECRET_KEY": "test"})
        self.client = self.app.test_client()

    def tearDown(self):
        os.unlink(self.path)

    def test_login_and_dashboard(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        response = self.client.post(
            "/login", data={"username": "admin", "password": "admin123"}, follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Android Security Dashboard", response.data)


if __name__ == "__main__":
    unittest.main()
