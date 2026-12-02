from datetime import UTC, datetime
from uuid import uuid4

import httpx
import jwt
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from django.test import SimpleTestCase, override_settings
from rest_framework.test import APIClient

ISSUER = "https://auth.conectanexus.ufps.edu.co"
AUDIENCES = ["conecta-nexus-gateway", "conecta-nexus-services"]
AUTH_BASE_URL = "http://auth:8000"
PROFILE_BASE_URL = "http://profile:8000"


def _public_pem(key) -> str:
    return (
        key.public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


class ModerationUserListTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        configuration = override_settings(
            JWT_PUBLIC_KEY=_public_pem(cls.signer),
            JWT_ISSUER=ISSUER,
            JWT_AUDIENCES=AUDIENCES,
            AUTH_SERVICE_URL=AUTH_BASE_URL,
            PROFILE_SERVICE_URL=PROFILE_BASE_URL,
        )
        configuration.enable()
        cls.addClassCleanup(configuration.disable)

    def setUp(self):
        self.client = APIClient()

    def _token(self, **overrides) -> str:
        now = int(datetime.now(UTC).timestamp())
        claims = {
            "iss": ISSUER,
            "aud": AUDIENCES,
            "sub": str(uuid4()),
            "jti": str(uuid4()),
            "iat": now,
            "nbf": now,
            "exp": now + 900,
            "type": "access",
            "email": "moderator@ufps.edu.co",
            "role": "ADMIN",
            "is_active": True,
            "scope": "challenge:moderate user:status:write audit:read profile:read_all",
            **overrides,
        }
        return jwt.encode(claims, self.signer, algorithm="RS256")

    def test_requires_admin_role(self):
        student_token = self._token(role="STUDENT", scope="challenge:read")
        resp = self.client.get(
            "/api/v1/moderation/users/",
            HTTP_AUTHORIZATION=f"Bearer {student_token}",
        )
        self.assertEqual(resp.status_code, 403)

    @respx.mock
    def test_searches_profile_names_and_enriches_auth_users(self):
        uid = str(uuid4())
        admin_token = self._token()

        respx.get(f"{PROFILE_BASE_URL}/api/v1/profiles/admin/directory").mock(
            return_value=httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "user_id": uid,
                            "profile_type": "STUDENT",
                            "display_name": "Mateo Villamizar",
                            "subtitle": "Cód. 1152104 · 8.° sem.",
                        }
                    ]
                },
            )
        )
        respx.get(f"{AUTH_BASE_URL}/api/v1/auth/users").mock(
            return_value=httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": uid,
                            "email": "mateo.villamizar@ufps.edu.co",
                            "role": "STUDENT",
                            "is_active": True,
                            "is_email_verified": False,
                            "created_at": "2026-12-02T00:00:00Z",
                        }
                    ],
                    "total": 1,
                    "page": 1,
                    "limit": 10,
                    "pages": 1,
                },
            )
        )

        resp = self.client.get(
            "/api/v1/moderation/users/?q=Mateo&role=STUDENT",
            HTTP_AUTHORIZATION=f"Bearer {admin_token}",
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["count"], 1)
        self.assertEqual(body["results"][0]["id"], uid)
        self.assertEqual(body["results"][0]["display_name"], "Mateo Villamizar")
        self.assertEqual(body["results"][0]["subtitle"], "Cód. 1152104 · 8.° sem.")

    @respx.mock
    def test_degrades_gracefully_if_profile_service_unavailable(self):
        uid = str(uuid4())
        admin_token = self._token()

        respx.get(f"{PROFILE_BASE_URL}/api/v1/profiles/admin/directory").mock(
            return_value=httpx.Response(503, json={"detail": "down"})
        )
        respx.get(f"{AUTH_BASE_URL}/api/v1/auth/users").mock(
            return_value=httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": uid,
                            "email": "empresa@example.co",
                            "role": "COMPANY",
                            "is_active": True,
                            "is_email_verified": False,
                            "created_at": "2026-12-02T00:00:00Z",
                        }
                    ],
                    "total": 1,
                    "page": 1,
                    "limit": 10,
                    "pages": 1,
                },
            )
        )

        resp = self.client.get(
            "/api/v1/moderation/users/",
            HTTP_AUTHORIZATION=f"Bearer {admin_token}",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["results"][0]["email"], "empresa@example.co")
        self.assertIsNone(resp.json()["results"][0]["display_name"])
