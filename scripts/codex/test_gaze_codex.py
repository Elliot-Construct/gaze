import argparse
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import chatgpt_oauth as oauth
import gaze_codex as broker
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


def profile(subject, client_id):
    return {
        "subject": subject,
        "client_id": client_id,
        "email": "person@example.invalid",
        "id_token": "synthetic-id-token",
        "refresh_token": "synthetic-refresh-token",
        "scope": oauth.PLAN_SCOPE,
        "access_token": "synthetic-access-token",
        "expires_at": int(time.time()) + 300,
        "workers": 2,
    }


class OAuthTests(unittest.TestCase):
    def test_callback_binds_state_and_existing_registration(self):
        uri = "/auth/callback?state=good&code=sample&client_id=oaiapp_test"
        self.assertEqual(
            oauth.callback_parameters(uri, "good", None), ("oaiapp_test", "sample")
        )
        self.assertIsNone(oauth.callback_parameters(uri, "other", None))
        self.assertIsNone(oauth.callback_parameters(uri + "&state=good", "good", None))
        with self.assertRaises(oauth.SignInError):
            oauth.callback_parameters(uri, "good", "oaiapp_other")
        with self.assertRaises(oauth.SignInError):
            oauth.callback_parameters(
                "/auth/callback?state=good&code=sample", "good", None
            )

    def test_verified_identity_binds_signature_audience_issuer_and_nonce(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
        jwk["kid"] = "test"
        claims = {
            "iss": oauth.ISSUER,
            "aud": "oaiapp_test",
            "sub": "id",
            "nonce": "expected",
            "exp": int(time.time()) + 30,
        }
        token = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test"})
        with (
            patch.object(
                oauth,
                "endpoint_from_discovery",
                return_value="https://auth.openai.com/.well-known/jwks.json",
            ),
            patch.object(oauth, "request", return_value={"keys": [jwk]}),
        ):
            self.assertEqual(
                oauth.verify_identity(token, "oaiapp_test", "expected")["sub"], "id"
            )
            for audience, nonce in [("other", "expected"), ("oaiapp_test", "wrong")]:
                with self.assertRaises(oauth.SignInError):
                    oauth.verify_identity(token, audience, nonce)
            invalid = jwt.encode(
                {**claims, "iss": "https://example.invalid"},
                key,
                algorithm="RS256",
                headers={"kid": "test"},
            )
            with self.assertRaises(oauth.SignInError):
                oauth.verify_identity(invalid, "oaiapp_test", "expected")

    def test_identity_only_grant_has_no_inference_credentials(self):
        response = {"access_token": "synthetic", "scope": "openid profile email"}
        self.assertEqual(
            oauth.token_fields(response), {"scope": "openid profile email"}
        )


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.state = broker.State(Path(self.directory.name))
        self.add_profile("alpha", profile("same-identity", "oaiapp_alpha"))
        self.add_profile("bravo", profile("same-identity", "oaiapp_bravo"))
        self.add_profile("charlie", profile("other-identity", "oaiapp_charlie"))

    def add_profile(self, label, data):
        path = self.state.account_path(label) / "profile.json"
        broker.write_record(path, data)
        return path

    def test_pool_round_robins_new_sessions_and_keeps_existing_binding(self):
        first = self.state.select_account(["bravo", "alpha"])
        session = self.state.new_session(first, Path.cwd())
        restarted = broker.State(self.state.path)
        self.assertEqual(first, "alpha")
        self.assertEqual(restarted.select_account(["alpha", "bravo"]), "bravo")
        saved = broker.read_record(self.state.sessions / session / "session.json")
        self.assertEqual(saved["account"], "alpha")
        self.assertEqual(
            restarted.profile_for_session(saved)[1]["client_id"], "oaiapp_alpha"
        )
        self.add_profile("alpha", profile("same-identity", "oaiapp_replacement"))
        with self.assertRaises(oauth.SignInError):
            restarted.profile_for_session(saved)
        with self.assertRaises(oauth.SignInError):
            restarted.select_account(["alpha", "charlie"])

    def test_worker_capacity_is_isolated_and_releases_on_error(self):
        alpha = self.state.account_path("alpha")
        bravo = self.state.account_path("bravo")
        with (
            self.state.worker(alpha, 2) as first,
            self.state.worker(alpha, 2) as second,
        ):
            self.assertNotEqual(first, second)
            with self.assertRaises(oauth.SignInError), self.state.worker(alpha, 2):
                self.fail("leased an exhausted account")
            with self.state.worker(bravo, 1) as other:
                self.assertEqual(other, 1)
        with self.assertRaises(RuntimeError), self.state.worker(alpha, 1):
            raise RuntimeError("synthetic worker error")
        with self.state.worker(alpha, 1) as slot:
            self.assertEqual(slot, 1)

    def test_refresh_serializes_and_persists_rotated_credentials(self):
        original = profile("same-identity", "oaiapp_alpha")
        path = self.add_profile("alpha", {**original, "expires_at": 0})
        updated = {
            "scope": oauth.PLAN_SCOPE,
            "access_token": "synthetic-access-rotated",
            "refresh_token": "synthetic-refresh-rotated",
            "expires_at": int(time.time()) + 300,
        }
        grants = []
        with patch.object(oauth, "refresh", return_value=updated) as refresh:
            workers = [
                threading.Thread(
                    target=lambda: grants.append(self.state.access("alpha"))
                )
                for _ in range(5)
            ]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=5)
            refresh.assert_called_once()
        self.assertEqual(len(grants), 5)
        self.assertTrue(
            all(grant["access_token"] == updated["access_token"] for grant in grants)
        )
        self.assertEqual(
            broker.read_record(path)["refresh_token"], updated["refresh_token"]
        )
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_logout_clears_credentials_and_preserves_registration(self):
        with patch.object(oauth, "revoke") as revoke:
            self.state.logout("alpha")
            revoke.assert_called_once()
        record = broker.read_record(self.state.account_path("alpha") / "profile.json")
        self.assertEqual(record["client_id"], "oaiapp_alpha")
        self.assertFalse(broker.accepted(record))
        self.assertNotIn("id_token", record)
        self.assertNotIn("refresh_token", record)
        with self.assertRaises(broker.AccountUnavailable):
            self.state.access("alpha")

    def test_runner_pins_local_transport_and_disables_retries(self):
        args = argparse.Namespace(
            command="exec", resume=False, model="example-model", prompt="Example"
        )
        argv = broker.codex_command(args, "127.0.0.1:9876", Path.cwd())
        for expected in (
            'model_providers.gaze_plan.base_url="http://127.0.0.1:9876/v1"',
            'model_providers.gaze_plan.env_key="GAZE_PLAN_LOCAL_CAPABILITY"',
            "model_providers.gaze_plan.request_max_retries=0",
            "model_providers.gaze_plan.stream_max_retries=0",
        ):
            self.assertIn(expected, argv)
        self.assertNotIn("synthetic-access-token", argv)


if __name__ == "__main__":
    unittest.main()
