from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
BLUEPRINT = ROOT / "render.yaml"


class RenderBlueprintBudgetTests(unittest.TestCase):
    """Prevent accidental paid or ephemeral infrastructure in the free deployment."""

    @classmethod
    def setUpClass(cls):
        cls.manifest = BLUEPRINT.read_text(encoding="utf-8")

    def test_blueprint_defines_exactly_one_free_web_service(self):
        service_lines = [line.strip() for line in self.manifest.splitlines()
                         if line.strip().startswith("- type:")]
        self.assertEqual(service_lines, ["- type: web"])
        self.assertIn("plan: free", self.manifest)
        self.assertIn("runtime: python", self.manifest)

    def test_hosted_service_uses_existing_neon_database(self):
        self.assertIn("- key: DATABASE_URL\n        sync: false", self.manifest)
        self.assertIn('- key: REQUIRE_DATABASE_URL\n        value: "true"', self.manifest)

    def test_only_admin_session_secret_is_generated(self):
        self.assertIn("- key: ADMIN_SESSION_SECRET\n        generateValue: true", self.manifest)
        self.assertNotIn("VERIFICATION_SECRET", self.manifest)

    def test_model_is_built_and_health_check_is_configured(self):
        self.assertIn("python -m app.train", self.manifest)
        self.assertIn("healthCheckPath: /api/health", self.manifest)


if __name__ == "__main__":
    unittest.main()
