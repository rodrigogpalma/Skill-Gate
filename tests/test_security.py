import unittest


class SecurityTests(unittest.TestCase):
    def test_rejects_github_lookalike_host(self):
        from skill_gate.docker_runner import validate_repo_url

        with self.assertRaises(ValueError):
            validate_repo_url("https://github.com.example.invalid/org/skill")
