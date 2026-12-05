from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
BLUEPRINT = ROOT / "render.yaml"


class RenderBlueprintBudgetTests(unittest.TestCase):
    """Prevent accidental paid or ephemeral infrastructure in the free deployment."""

    @classmethod
    def setUpClass(cls):
        cls.manifest = BLUEPRINT.read_text(encoding="utf-8")

    def test_blueprint_defines_exactly_one_free_web_service(self):
        service_types = re.findall(r"(?m)^\s*- type: ([a-z_]+)\s*$", self.manifest)
        self.assertEqual(
            service_types,
            ["web"],
            "The zero-cost deployment must not add databases, workers, or paid services.",
        )
        self.assertRegex(self.manifest, r"(?m)^\s+plan: free\s*$")
        self.assertRegex(self.manifest, r"(?m)^\s+runtime: python\s*$")

    def test_hosted_service_requires_persistent_database_configuration(self):
        self.assertRegex(
            self.manifest,
            r"(?m)^\s+- key: DATABASE_URL\n\s+sync: false\s*$",
        )
        self.assertRegex(
            self.manifest,
            r'(?m)^\s+- key: REQUIRE_DATABASE_URL\n\s+value: "true"\s*$',
        )

    def test_application_secrets_are_generated_not_committed(self):
        for key in ("VERIFICATION_SECRET", "ADMIN_SESSION_SECRET"):
            with self.subTest(key=key):
                self.assertRegex(
                    self.manifest,
                    rf"(?m)^\s+- key: {key}\n\s+generateValue: true\s*$",
                )

    def test_model_is_built_and_health_check_is_configured(self):
        self.assertIn("python -m app.train", self.manifest)
        self.assertRegex(
            self.manifest,
            r"(?m)^\s+healthCheckPath: /api/health\s*$",
        )


if __name__ == "__main__":
    unittest.main()
