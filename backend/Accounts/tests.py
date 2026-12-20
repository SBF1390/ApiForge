from unittest.mock import patch
from datetime import timedelta
import uuid

from django.contrib.auth.tokens import default_token_generator
from django.test import TestCase, override_settings
from django.db import IntegrityError, transaction
from django.core import mail, signing
from django.core.cache import cache
from django.utils import timezone

from rest_framework.test import APIClient
from rest_framework import status
from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken
from rest_framework_simplejwt.tokens import RefreshToken


from Accounts.models import User, EmailChangeRequest
from Accounts import views


# ============================================================
# TEST CONFIGURATION
# ============================================================

REGISTER_URL = "/api/v1/account/register/"
VERIFY_EMAIL_URL = "/api/v1/account/verify-email/"
RESEND_VERIFICATION_URL = "/api/v1/account/resend-verification/"
LOGIN_URL = "/api/v1/account/login/"
REFRESH_URL = "/api/v1/account/refresh/"
LOGOUT_URL = "/api/v1/account/logout/"
ME_URL = "/api/v1/account/me/"
PASSWORD_CHANGE_URL = "/api/v1/account/password/change/"
PASSWORD_RESET_REQUEST_URL = "/api/v1/account/password/reset/request/"
PASSWORD_RESET_CONFIRM_URL = "/api/v1/account/password/reset/confirm/"
GOOGLE_URL = "/api/v1/account/google/"
PASSWORD_EMAIL_CHANGE_URL = "/api/v1/account/email/change/password/"
GOOGLE_EMAIL_CHANGE_URL = "/api/v1/account/email/change/google/"
CONFIRM_EMAIL_CHANGE_URL = "/api/v1/account/email/change/confirm/"


TEST_PASSWORD = "N3ver-Reuse-This!Passphrase-2026"
NEW_PASSWORD = "An0ther-Unique!Passphrase-2026"


@override_settings(
    EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend",
)
class AccountsTestCase(TestCase):
    """
    Shared test setup and helper methods for the Accounts application.
    """

    def setUp(self):
        self.client = APIClient()
        cache.clear()

    def create_user(
        self,
        username = "testuser",
        email = "test@example.com",
        password = TEST_PASSWORD,
        first_name = "Test",
        status_value = User.Status.ACTIVE,
        email_verified = True,
        google_id = None,
    ):
        return User.objects.create_user(
            username = username,
            email = email,
            password = password,
            first_name = first_name,
            status = status_value,
            email_verified = email_verified,
            google_id = google_id,
        )

    def authenticate(self, user):
        self.client.force_authenticate(user = user)

    def verification_token(self, user):
        return signing.dumps(
            {"user_id": str(user.pk)},
            salt = views.VERIFICATION_SALT,
        )

    def email_change_token(self, change_request):
        return signing.dumps(
            {
                "request_id": str(change_request.pk),
                "user_id": str(change_request.user_id),
            },
            salt = views.EMAIL_CHANGE_SALT,
        )

    def create_refresh_token(self, user):
        return RefreshToken.for_user(user)

    def assert_refresh_token_blacklisted(self, refresh):
        return BlacklistedToken.objects.filter(
            outstanding_token__jti = refresh["jti"],
        ).exists()


# ============================================================
# 1. USER MODEL AND USER MANAGER
# ============================================================

class UserModelTests(AccountsTestCase):

    def test_user_creation(self):
        user = self.create_user()

        self.assertIsNotNone(user.pk)
        self.assertIsInstance(user.pk, uuid.UUID)
        self.assertEqual(user.username, "testuser")
        self.assertEqual(user.email, "test@example.com")
        self.assertTrue(user.check_password(TEST_PASSWORD))

    def test_password_is_hashed(self):
        user = self.create_user()

        self.assertNotEqual(user.password, TEST_PASSWORD)
        self.assertTrue(user.password.startswith("pbkdf2_"))

    def test_new_user_is_active_only_when_verified_and_active(self):
        user = self.create_user(
            status_value = User.Status.PENDING,
            email_verified = False,
        )

        self.assertFalse(user.is_active)

    def test_pending_verified_user_is_not_active(self):
        user = self.create_user(
            status_value = User.Status.PENDING,
            email_verified = True,
        )

        self.assertFalse(user.is_active)

    def test_active_unverified_user_is_not_active(self):
        user = self.create_user(email_verified = False)

        self.assertFalse(user.is_active)

    def test_active_verified_user_is_active(self):
        user = self.create_user()

        self.assertTrue(user.is_active)

    def test_suspended_user_is_not_active(self):
        user = self.create_user(
            status_value = User.Status.SUSPENDED,
        )

        self.assertFalse(user.is_active)

    def test_google_user_can_have_unusable_password(self):
        user = self.create_user(
            password = None,
            google_id = "google-sub-123",
        )

        self.assertFalse(user.has_usable_password())

    def test_username_is_case_insensitive_unique(self):
        self.create_user(username = "ExampleUser")

        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.create_user(
                    username = "exampleuser",
                    email = "another@example.com",
                )

    def test_email_is_case_insensitive_unique(self):
        self.create_user(email = "example@example.com")

        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                self.create_user(
                    username = "anotheruser",
                    email = "EXAMPLE@example.com",
                )

    def test_user_manager_normalizes_email(self):
        user = self.create_user(email = "  TEST@EXAMPLE.COM  ")

        self.assertEqual(user.email, "test@example.com")

    def test_user_manager_rejects_empty_username(self):
        with self.assertRaises(ValueError):
            User.objects.create_user(
                username = " ",
                email = "test@example.com",
                password = TEST_PASSWORD,
            )

    def test_user_manager_rejects_empty_email(self):
        with self.assertRaises(ValueError):
            User.objects.create_user(
                username = "testuser",
                email = " ",
                password = TEST_PASSWORD,
            )

    def test_user_manager_rejects_is_active_argument(self):
        with self.assertRaises(ValueError):
            User.objects.create_user(
                username = "testuser",
                email = "test@example.com",
                password = TEST_PASSWORD,
                is_active = True,
            )

    def test_superuser_creation(self):
        user = User.objects.create_superuser(
            username = "administrator",
            email = "admin@example.com",
            password = TEST_PASSWORD,
        )

        self.assertTrue(user.is_staff)
        self.assertTrue(user.is_superuser)
        self.assertTrue(user.email_verified)
        self.assertTrue(user.is_active)

    def test_superuser_rejects_non_staff(self):
        with self.assertRaises(ValueError):
            User.objects.create_superuser(
                username = "administrator",
                email = "admin@example.com",
                password = TEST_PASSWORD,
                is_staff = False,
            )

    def test_superuser_rejects_non_superuser(self):
        with self.assertRaises(ValueError):
            User.objects.create_superuser(
                username = "administrator",
                email = "admin@example.com",
                password = TEST_PASSWORD,
                is_superuser = False,
            )


# ============================================================
# 2. REGISTRATION
# ============================================================

class RegistrationTests(AccountsTestCase):

    def registration_data(self, **overrides):
        data = {
            "username": "newuser",
            "first_name": "New",
            "email": "newuser@example.com",
            "password": TEST_PASSWORD,
            "password_confirm": TEST_PASSWORD,
        }
        data.update(overrides)
        return data

    def test_successful_registration(self):
        response = self.client.post(
            REGISTER_URL,
            self.registration_data(),
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

        user = User.objects.get(username = "newuser")

        self.assertEqual(user.email, "newuser@example.com")
        self.assertFalse(user.email_verified)
        self.assertEqual(user.status, User.Status.PENDING)
        self.assertFalse(user.is_active)

    def test_registration_sends_verification_email(self):
        self.client.post(
            REGISTER_URL,
            self.registration_data(),
            format = "json",
        )

        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("verify", mail.outbox[0].subject.lower())

    def test_registration_rejects_duplicate_username(self):
        self.create_user(username = "existing")

        response = self.client.post(
            REGISTER_URL,
            self.registration_data(username = "existing"),
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_registration_rejects_case_insensitive_username_duplicate(self):
        self.create_user(username = "Existing")

        response = self.client.post(
            REGISTER_URL,
            self.registration_data(username = "existing"),
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_registration_rejects_duplicate_email(self):
        self.create_user(email = "existing@example.com")

        response = self.client.post(
            REGISTER_URL,
            self.registration_data(email = "existing@example.com"),
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_registration_rejects_case_insensitive_email_duplicate(self):
        self.create_user(email = "existing@example.com")

        response = self.client.post(
            REGISTER_URL,
            self.registration_data(email = "EXISTING@example.com"),
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_registration_rejects_password_mismatch(self):
        response = self.client.post(
            REGISTER_URL,
            self.registration_data(
                password_confirm = "Different-Password!2026",
            ),
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_registration_rejects_weak_password(self):
        response = self.client.post(
            REGISTER_URL,
            self.registration_data(
                password = "123",
                password_confirm = "123",
            ),
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_registration_rejects_invalid_username_characters(self):
        response = self.client.post(
            REGISTER_URL,
            self.registration_data(username = "invalid username!"),
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_registration_rejects_missing_fields(self):
        response = self.client.post(
            REGISTER_URL,
            {},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    @patch("Accounts.views.send_verification_email", side_effect = Exception("SMTP unavailable"))
    def test_registration_email_failure_does_not_delete_account(self, mocked_email):
        response = self.client.post(
            REGISTER_URL,
            self.registration_data(),
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_503_SERVICE_UNAVAILABLE,
        )
        self.assertTrue(
            User.objects.filter(username = "newuser").exists()
        )


# ============================================================
# 3. EMAIL VERIFICATION
# ============================================================

class EmailVerificationTests(AccountsTestCase):

    def test_successful_email_verification(self):
        user = self.create_user(
            status_value = User.Status.PENDING,
            email_verified = False,
        )

        response = self.client.post(
            VERIFY_EMAIL_URL,
            {"token": self.verification_token(user)},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user.refresh_from_db()

        self.assertTrue(user.email_verified)
        self.assertEqual(user.status, User.Status.ACTIVE)
        self.assertTrue(user.is_active)

    def test_invalid_verification_token(self):
        response = self.client.post(
            VERIFY_EMAIL_URL,
            {"token": "invalid-token"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_verification_token_for_nonexistent_user(self):
        token = signing.dumps(
            {"user_id": str(uuid.uuid4())},
            salt = views.VERIFICATION_SALT,
        )

        response = self.client.post(
            VERIFY_EMAIL_URL,
            {"token": token},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_already_verified_email(self):
        user = self.create_user()

        response = self.client.post(
            VERIFY_EMAIL_URL,
            {"token": self.verification_token(user)},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_suspended_account_cannot_be_verified(self):
        user = self.create_user(
            status_value = User.Status.SUSPENDED,
            email_verified = False,
        )

        response = self.client.post(
            VERIFY_EMAIL_URL,
            {"token": self.verification_token(user)},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

        user.refresh_from_db()
        self.assertFalse(user.email_verified)


# ============================================================
# 4. RESEND VERIFICATION
# ============================================================

class ResendVerificationTests(AccountsTestCase):

    def test_resend_verification_for_pending_user(self):
        user = self.create_user(
            status_value = User.Status.PENDING,
            email_verified = False,
        )

        response = self.client.post(
            RESEND_VERIFICATION_URL,
            {"email": user.email},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(mail.outbox), 1)

    def test_unknown_email_receives_generic_response(self):
        response = self.client.post(
            RESEND_VERIFICATION_URL,
            {"email": "unknown@example.com"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(mail.outbox), 0)

    def test_known_and_unknown_email_responses_are_identical(self):
        user = self.create_user(
            status_value = User.Status.PENDING,
            email_verified = False,
        )

        known_response = self.client.post(
            RESEND_VERIFICATION_URL,
            {"email": user.email},
            format = "json",
        )

        cache.clear()

        unknown_response = self.client.post(
            RESEND_VERIFICATION_URL,
            {"email": "unknown@example.com"},
            format = "json",
        )

        self.assertEqual(
            known_response.data["detail"],
            unknown_response.data["detail"],
        )

    def test_verified_user_does_not_receive_another_verification_email(self):
        user = self.create_user()

        self.client.post(
            RESEND_VERIFICATION_URL,
            {"email": user.email},
            format = "json",
        )

        self.assertEqual(len(mail.outbox), 0)

    @patch("Accounts.views.send_verification_email", side_effect = Exception("SMTP unavailable"))
    def test_resend_email_failure(self, mocked_email):
        user = self.create_user(
            status_value = User.Status.PENDING,
            email_verified = False,
        )

        response = self.client.post(
            RESEND_VERIFICATION_URL,
            {"email": user.email},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_503_SERVICE_UNAVAILABLE,
        )


# ============================================================
# 5. LOGIN
# ============================================================

class LoginTests(AccountsTestCase):

    def test_login_with_username(self):
        self.create_user()

        response = self.client.post(
            LOGIN_URL,
            {
                "identifier": "testuser",
                "password": TEST_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("access", response.data)
        self.assertIn("refresh_token", response.cookies)

    def test_login_with_email(self):
        self.create_user()

        response = self.client.post(
            LOGIN_URL,
            {
                "identifier": "test@example.com",
                "password": TEST_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_login_is_case_insensitive(self):
        self.create_user()

        response = self.client.post(
            LOGIN_URL,
            {
                "identifier": "TESTUSER",
                "password": TEST_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_login_rejects_wrong_password(self):
        self.create_user()

        response = self.client.post(
            LOGIN_URL,
            {
                "identifier": "testuser",
                "password": "Wrong-Password!2026",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_login_rejects_unknown_user(self):
        response = self.client.post(
            LOGIN_URL,
            {
                "identifier": "unknown",
                "password": TEST_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_login_rejects_pending_account(self):
        self.create_user(
            status_value = User.Status.PENDING,
            email_verified = False,
        )

        response = self.client.post(
            LOGIN_URL,
            {
                "identifier": "testuser",
                "password": TEST_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_login_rejects_suspended_account(self):
        self.create_user(
            status_value = User.Status.SUSPENDED,
        )

        response = self.client.post(
            LOGIN_URL,
            {
                "identifier": "testuser",
                "password": TEST_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_refresh_cookie_is_httponly(self):
        self.create_user()

        response = self.client.post(
            LOGIN_URL,
            {
                "identifier": "testuser",
                "password": TEST_PASSWORD,
            },
            format = "json",
        )

        cookie = response.cookies["refresh_token"]

        self.assertTrue(cookie["httponly"])
        self.assertEqual(cookie["path"], "/api/v1/account/")


# ============================================================
# 6. JWT REFRESH AND LOGOUT
# ============================================================

class TokenLifecycleTests(AccountsTestCase):

    def test_refresh_without_cookie_is_rejected(self):
        response = self.client.post(
            REFRESH_URL,
            {},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_successful_refresh(self):
        user = self.create_user()
        refresh = self.create_refresh_token(user)

        self.client.cookies["refresh_token"] = str(refresh)

        response = self.client.post(
            REFRESH_URL,
            {},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertIn("access", response.data)
        self.assertIn("refresh_token", response.cookies)
        self.assertTrue(self.assert_refresh_token_blacklisted(refresh))

    def test_invalid_refresh_token_is_rejected(self):
        self.client.cookies["refresh_token"] = "invalid-token"

        response = self.client.post(
            REFRESH_URL,
            {},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_blacklisted_refresh_token_cannot_be_reused(self):
        user = self.create_user()
        refresh = self.create_refresh_token(user)

        refresh.blacklist()
        self.client.cookies["refresh_token"] = str(refresh)

        response = self.client.post(
            REFRESH_URL,
            {},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_refresh_rejects_inactive_user(self):
        user = self.create_user()
        refresh = self.create_refresh_token(user)

        user.status = User.Status.SUSPENDED
        user.save(update_fields = ["status"])

        self.client.cookies["refresh_token"] = str(refresh)

        response = self.client.post(
            REFRESH_URL,
            {},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_403_FORBIDDEN,
        )

    def test_logout_without_token_is_successful(self):
        response = self.client.post(
            LOGOUT_URL,
            {},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

    def test_logout_blacklists_refresh_token(self):
        user = self.create_user()
        refresh = self.create_refresh_token(user)

        self.client.cookies["refresh_token"] = str(refresh)

        response = self.client.post(
            LOGOUT_URL,
            {},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertTrue(self.assert_refresh_token_blacklisted(refresh))

    def test_logout_clears_refresh_cookie(self):
        user = self.create_user()
        refresh = self.create_refresh_token(user)

        self.client.cookies["refresh_token"] = str(refresh)

        response = self.client.post(
            LOGOUT_URL,
            {},
            format = "json",
        )

        self.assertIn("refresh_token", response.cookies)
        self.assertEqual(response.cookies["refresh_token"].value, "")


# ============================================================
# 7. PROFILE
# ============================================================

class ProfileTests(AccountsTestCase):

    def test_me_requires_authentication(self):
        response = self.client.get(ME_URL)

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_me_returns_current_user(self):
        user = self.create_user()
        self.authenticate(user)

        response = self.client.get(ME_URL)

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["username"], user.username)
        self.assertEqual(response.data["email"], user.email)

    def test_me_does_not_expose_password(self):
        user = self.create_user()
        self.authenticate(user)

        response = self.client.get(ME_URL)

        self.assertNotIn("password", response.data)
        self.assertNotIn("google_id", response.data)

    def test_profile_update_first_name(self):
        user = self.create_user()
        self.authenticate(user)

        response = self.client.patch(
            ME_URL,
            {"first_name": "Updated"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user.refresh_from_db()
        self.assertEqual(user.first_name, "Updated")

    def test_profile_update_username(self):
        user = self.create_user()
        self.authenticate(user)

        response = self.client.patch(
            ME_URL,
            {"username": "updateduser"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user.refresh_from_db()
        self.assertEqual(user.username, "updateduser")

    def test_profile_rejects_existing_username(self):
        self.create_user(
            username = "taken",
            email = "taken@example.com",
        )

        user = self.create_user()
        self.authenticate(user)

        response = self.client.patch(
            ME_URL,
            {"username": "taken"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)


# ============================================================
# 8. PASSWORD CHANGE
# ============================================================

class PasswordChangeTests(AccountsTestCase):

    def test_password_change_success(self):
        user = self.create_user()
        refresh = self.create_refresh_token(user)

        self.authenticate(user)

        response = self.client.post(
            PASSWORD_CHANGE_URL,
            {
                "current_password": TEST_PASSWORD,
                "new_password": NEW_PASSWORD,
                "new_password_confirm": NEW_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user.refresh_from_db()

        self.assertTrue(user.check_password(NEW_PASSWORD))
        self.assertFalse(user.check_password(TEST_PASSWORD))
        self.assertTrue(self.assert_refresh_token_blacklisted(refresh))

    def test_password_change_rejects_wrong_current_password(self):
        user = self.create_user()
        self.authenticate(user)

        response = self.client.post(
            PASSWORD_CHANGE_URL,
            {
                "current_password": "Wrong-Password!2026",
                "new_password": NEW_PASSWORD,
                "new_password_confirm": NEW_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_password_change_rejects_mismatched_passwords(self):
        user = self.create_user()
        self.authenticate(user)

        response = self.client.post(
            PASSWORD_CHANGE_URL,
            {
                "current_password": TEST_PASSWORD,
                "new_password": NEW_PASSWORD,
                "new_password_confirm": "Different-Password!2026",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_password_change_rejects_same_password(self):
        user = self.create_user()
        self.authenticate(user)

        response = self.client.post(
            PASSWORD_CHANGE_URL,
            {
                "current_password": TEST_PASSWORD,
                "new_password": TEST_PASSWORD,
                "new_password_confirm": TEST_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_password_change_requires_authentication(self):
        response = self.client.post(
            PASSWORD_CHANGE_URL,
            {},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_google_user_cannot_change_local_password(self):
        user = self.create_user(
            password = None,
            google_id = "google-sub-123",
        )
        self.authenticate(user)

        response = self.client.post(
            PASSWORD_CHANGE_URL,
            {
                "current_password": TEST_PASSWORD,
                "new_password": NEW_PASSWORD,
                "new_password_confirm": NEW_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)


# ============================================================
# 9. GOOGLE AUTHENTICATION
# ============================================================

class GoogleAuthenticationTests(AccountsTestCase):

    def google_identity(
        self,
        google_id = "google-sub-123",
        email = "googleuser@gmail.com",
        first_name = "Google",
        hosted_domain = "",
    ):
        return {
            "google_id": google_id,
            "email": email,
            "first_name": first_name,
            "hosted_domain": hosted_domain,
        }

    @patch("Accounts.views.verify_google_token")
    def test_google_gmail_registration(self, mocked_verify):
        mocked_verify.return_value = self.google_identity()

        response = self.client.post(
            GOOGLE_URL,
            {"id_token": "fake-google-token"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user = User.objects.get(email = "googleuser@gmail.com")

        self.assertEqual(user.google_id, "google-sub-123")
        self.assertTrue(user.email_verified)
        self.assertTrue(user.is_active)
        self.assertFalse(user.has_usable_password())

    @patch("Accounts.views.verify_google_token")
    def test_google_workspace_authoritative_email(self, mocked_verify):
        mocked_verify.return_value = self.google_identity(
            email = "person@company.example",
            hosted_domain = "company.example",
        )

        response = self.client.post(
            GOOGLE_URL,
            {"id_token": "fake-google-token"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user = User.objects.get(email = "person@company.example")
        self.assertTrue(user.is_active)

    @patch("Accounts.views.verify_google_token")
    def test_non_authoritative_google_email_requires_verification(self, mocked_verify):
        mocked_verify.return_value = self.google_identity(
            email = "person@external.example",
            hosted_domain = "",
        )

        response = self.client.post(
            GOOGLE_URL,
            {"id_token": "fake-google-token"},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_202_ACCEPTED,
        )

        user = User.objects.get(email = "person@external.example")

        self.assertFalse(user.email_verified)
        self.assertEqual(user.status, User.Status.PENDING)
        self.assertEqual(len(mail.outbox), 1)

    @patch("Accounts.views.verify_google_token")
    def test_google_does_not_silently_link_existing_email(self, mocked_verify):
        self.create_user(email = "existing@gmail.com")
        mocked_verify.return_value = self.google_identity(
            email = "existing@gmail.com",
        )

        response = self.client.post(
            GOOGLE_URL,
            {"id_token": "fake-google-token"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)

    @patch("Accounts.views.verify_google_token")
    def test_existing_google_identity_can_login(self, mocked_verify):
        user = self.create_user(
            password = None,
            google_id = "google-sub-123",
            email = "googleuser@gmail.com",
        )
        mocked_verify.return_value = self.google_identity()

        response = self.client.post(
            GOOGLE_URL,
            {"id_token": "fake-google-token"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(response.data["user"]["id"], str(user.pk))

    @patch("Accounts.views.verify_google_token")
    def test_suspended_google_account_cannot_login(self, mocked_verify):
        self.create_user(
            password = None,
            google_id = "google-sub-123",
            email = "googleuser@gmail.com",
            status_value = User.Status.SUSPENDED,
        )
        mocked_verify.return_value = self.google_identity()

        response = self.client.post(
            GOOGLE_URL,
            {"id_token": "fake-google-token"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    @patch(
        "Accounts.views.verify_google_token",
        side_effect = ValueError("Invalid Google token."),
    )
    def test_invalid_google_token(self, mocked_verify):
        response = self.client.post(
            GOOGLE_URL,
            {"id_token": "invalid"},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    @patch(
        "Accounts.views.verify_google_token",
        side_effect = ValueError("Google authentication is not configured."),
    )
    def test_google_authentication_not_configured(self, mocked_verify):
        response = self.client.post(
            GOOGLE_URL,
            {"id_token": "fake-token"},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    @patch("Accounts.views.verify_google_token")
    def test_google_username_collision_is_handled(self, mocked_verify):
        self.create_user(
            username = "googleuser",
            email = "other@example.com",
        )

        mocked_verify.return_value = self.google_identity(
            email = "googleuser@gmail.com",
        )

        response = self.client.post(
            GOOGLE_URL,
            {"id_token": "fake-google-token"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user = User.objects.get(email = "googleuser@gmail.com")
        self.assertNotEqual(user.username.lower(), "googleuser")


# ============================================================
# 10. PASSWORD-BASED EMAIL CHANGE
# ============================================================

class PasswordEmailChangeTests(AccountsTestCase):

    def test_email_change_request_requires_authentication(self):
        response = self.client.post(
            PASSWORD_EMAIL_CHANGE_URL,
            {},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_google_user_cannot_use_password_email_change(self):
        user = self.create_user(
            password = None,
            google_id = "google-sub-123",
        )
        self.authenticate(user)

        response = self.client.post(
            PASSWORD_EMAIL_CHANGE_URL,
            {
                "current_password": TEST_PASSWORD,
                "new_email": "new@example.com",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_password_email_change_creates_pending_request(self):
        user = self.create_user()
        self.authenticate(user)

        response = self.client.post(
            PASSWORD_EMAIL_CHANGE_URL,
            {
                "current_password": TEST_PASSWORD,
                "new_email": "new@example.com",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user.refresh_from_db()

        self.assertEqual(user.email, "test@example.com")
        self.assertTrue(
            EmailChangeRequest.objects.filter(user = user).exists()
        )
        self.assertEqual(len(mail.outbox), 1)

    def test_password_email_change_requires_correct_password(self):
        user = self.create_user()
        self.authenticate(user)

        response = self.client.post(
            PASSWORD_EMAIL_CHANGE_URL,
            {
                "current_password": "Wrong-Password!2026",
                "new_email": "new@example.com",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_password_email_change_rejects_existing_email(self):
        self.create_user(
            username = "other",
            email = "other@example.com",
        )
        user = self.create_user()
        self.authenticate(user)

        response = self.client.post(
            PASSWORD_EMAIL_CHANGE_URL,
            {
                "current_password": TEST_PASSWORD,
                "new_email": "other@example.com",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_email_changes_only_after_confirmation(self):
        user = self.create_user()
        refresh = self.create_refresh_token(user)
        self.authenticate(user)

        self.client.post(
            PASSWORD_EMAIL_CHANGE_URL,
            {
                "current_password": TEST_PASSWORD,
                "new_email": "new@example.com",
            },
            format = "json",
        )

        change_request = EmailChangeRequest.objects.get(user = user)
        token = self.email_change_token(change_request)

        response = self.client.post(
            CONFIRM_EMAIL_CHANGE_URL,
            {"token": token},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user.refresh_from_db()

        self.assertEqual(user.email, "new@example.com")
        self.assertTrue(user.email_verified)
        self.assertTrue(self.assert_refresh_token_blacklisted(refresh))
        self.assertFalse(
            EmailChangeRequest.objects.filter(user = user).exists()
        )

    def test_invalid_email_change_token(self):
        response = self.client.post(
            CONFIRM_EMAIL_CHANGE_URL,
            {"token": "invalid-token"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_email_change_request_expires(self):
        user = self.create_user()

        change_request = EmailChangeRequest.objects.create(
            user = user,
            new_email = "expired@example.com",
        )

        EmailChangeRequest.objects.filter(
            pk = change_request.pk,
        ).update(
            created_at = timezone.now() - timedelta(days = 2),
        )

        token = self.email_change_token(change_request)

        response = self.client.post(
            CONFIRM_EMAIL_CHANGE_URL,
            {"token": token},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)

        user.refresh_from_db()
        self.assertEqual(user.email, "test@example.com")


# ============================================================
# 11. GOOGLE EMAIL CHANGE
# ============================================================

class GoogleEmailChangeTests(AccountsTestCase):

    def google_identity(
        self,
        google_id,
        email,
        first_name = "Google",
        hosted_domain = "",
    ):
        return {
            "google_id": google_id,
            "email": email,
            "first_name": first_name,
            "hosted_domain": hosted_domain,
        }

    def create_google_user(self):
        return self.create_user(
            username = "googleuser",
            email = "old@gmail.com",
            password = None,
            google_id = "old-google-id",
            first_name = "Original",
        )

    @patch("Accounts.views.verify_google_token")
    def test_google_email_change_success(self, mocked_verify):
        user = self.create_google_user()

        mocked_verify.side_effect = [
            self.google_identity(
                "old-google-id",
                "old@gmail.com",
                "Original",
            ),
            self.google_identity(
                "new-google-id",
                "new@gmail.com",
                "New Name",
            ),
        ]

        self.authenticate(user)

        response = self.client.post(
            GOOGLE_EMAIL_CHANGE_URL,
            {
                "old_id_token": "old-token",
                "new_id_token": "new-token",
                "preserve_first_name": True,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user.refresh_from_db()

        self.assertEqual(user.email, "new@gmail.com")
        self.assertEqual(user.google_id, "new-google-id")
        self.assertEqual(user.first_name, "Original")

    @patch("Accounts.views.verify_google_token")
    def test_google_email_change_can_update_first_name(self, mocked_verify):
        user = self.create_google_user()

        mocked_verify.side_effect = [
            self.google_identity(
                "old-google-id",
                "old@gmail.com",
            ),
            self.google_identity(
                "new-google-id",
                "new@gmail.com",
                "New Name",
            ),
        ]

        self.authenticate(user)

        response = self.client.post(
            GOOGLE_EMAIL_CHANGE_URL,
            {
                "old_id_token": "old-token",
                "new_id_token": "new-token",
                "preserve_first_name": False,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user.refresh_from_db()
        self.assertEqual(user.first_name, "New Name")

    @patch("Accounts.views.verify_google_token")
    def test_google_email_change_rejects_wrong_old_identity(self, mocked_verify):
        user = self.create_google_user()

        mocked_verify.side_effect = [
            self.google_identity(
                "someone-else",
                "someone@gmail.com",
            ),
            self.google_identity(
                "new-google-id",
                "new@gmail.com",
            ),
        ]

        self.authenticate(user)

        response = self.client.post(
            GOOGLE_EMAIL_CHANGE_URL,
            {
                "old_id_token": "wrong-old-token",
                "new_id_token": "new-token",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    @patch("Accounts.views.verify_google_token")
    def test_google_email_change_rejects_same_google_identity(self, mocked_verify):
        user = self.create_google_user()

        identity = self.google_identity(
            "old-google-id",
            "old@gmail.com",
        )
        mocked_verify.side_effect = [identity, identity]

        self.authenticate(user)

        response = self.client.post(
            GOOGLE_EMAIL_CHANGE_URL,
            {
                "old_id_token": "old-token",
                "new_id_token": "same-token",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    @patch("Accounts.views.verify_google_token")
    def test_google_email_change_rejects_existing_email(self, mocked_verify):
        user = self.create_google_user()

        self.create_user(
            username = "other",
            email = "taken@gmail.com",
        )

        mocked_verify.side_effect = [
            self.google_identity("old-google-id", "old@gmail.com"),
            self.google_identity("new-google-id", "taken@gmail.com"),
        ]

        self.authenticate(user)

        response = self.client.post(
            GOOGLE_EMAIL_CHANGE_URL,
            {
                "old_id_token": "old-token",
                "new_id_token": "new-token",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_409_CONFLICT)

    @patch("Accounts.views.verify_google_token")
    def test_non_authoritative_google_email_requires_confirmation(self, mocked_verify):
        user = self.create_google_user()

        mocked_verify.side_effect = [
            self.google_identity("old-google-id", "old@gmail.com"),
            self.google_identity(
                "new-google-id",
                "new@external.example",
            ),
        ]

        self.authenticate(user)

        response = self.client.post(
            GOOGLE_EMAIL_CHANGE_URL,
            {
                "old_id_token": "old-token",
                "new_id_token": "new-token",
                "preserve_first_name": True,
            },
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_202_ACCEPTED,
        )

        user.refresh_from_db()

        self.assertEqual(user.email, "old@gmail.com")
        self.assertTrue(
            EmailChangeRequest.objects.filter(user = user).exists()
        )

    def test_google_email_change_requires_authentication(self):
        response = self.client.post(
            GOOGLE_EMAIL_CHANGE_URL,
            {},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )


# ============================================================
# 12. PASSWORD RESET
# ============================================================

class PasswordResetTests(AccountsTestCase):

    def extract_reset_token(self, email):
        marker = "Use this token to set a new password:\n\n"
        return email.body.split(marker, 1)[1].splitlines()[0].strip()

    def test_password_reset_request_sends_email(self):
        user = self.create_user()

        response = self.client.post(
            PASSWORD_RESET_REQUEST_URL,
            {"email": user.email},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("reset", mail.outbox[0].subject.lower())

    def test_password_reset_unknown_email_returns_generic_response(self):
        response = self.client.post(
            PASSWORD_RESET_REQUEST_URL,
            {"email": "unknown@example.com"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(mail.outbox), 0)

    def test_password_reset_google_account_does_not_send_email(self):
        user = self.create_user(
            password = None,
            google_id = "google-sub-123",
        )

        response = self.client.post(
            PASSWORD_RESET_REQUEST_URL,
            {"email": user.email},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(mail.outbox), 0)

    def test_password_reset_responses_do_not_reveal_account_existence(self):
        user = self.create_user()

        known = self.client.post(
            PASSWORD_RESET_REQUEST_URL,
            {"email": user.email},
            format = "json",
        )

        cache.clear()

        unknown = self.client.post(
            PASSWORD_RESET_REQUEST_URL,
            {"email": "unknown@example.com"},
            format = "json",
        )

        self.assertEqual(known.status_code, unknown.status_code)
        self.assertEqual(known.data, unknown.data)

    def test_password_reset_confirmation_success(self):
        user = self.create_user()
        refresh = self.create_refresh_token(user)

        token = default_token_generator.make_token(user)

        response = self.client.post(
            PASSWORD_RESET_CONFIRM_URL,
            {
                "uid": str(user.pk),
                "token": token,
                "new_password": NEW_PASSWORD,
                "new_password_confirm": NEW_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)

        user.refresh_from_db()

        self.assertTrue(user.check_password(NEW_PASSWORD))
        self.assertTrue(self.assert_refresh_token_blacklisted(refresh))

    def test_password_reset_rejects_invalid_token(self):
        user = self.create_user()

        response = self.client.post(
            PASSWORD_RESET_CONFIRM_URL,
            {
                "uid": str(user.pk),
                "token": "invalid-token",
                "new_password": NEW_PASSWORD,
                "new_password_confirm": NEW_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_password_reset_rejects_nonexistent_user(self):
        response = self.client.post(
            PASSWORD_RESET_CONFIRM_URL,
            {
                "uid": str(uuid.uuid4()),
                "token": "invalid-token",
                "new_password": NEW_PASSWORD,
                "new_password_confirm": NEW_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_password_reset_rejects_mismatched_passwords(self):
        user = self.create_user()

        response = self.client.post(
            PASSWORD_RESET_CONFIRM_URL,
            {
                "uid": str(user.pk),
                "token": default_token_generator.make_token(user),
                "new_password": NEW_PASSWORD,
                "new_password_confirm": "Different-Password!2026",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_password_reset_rejects_weak_password(self):
        user = self.create_user()

        response = self.client.post(
            PASSWORD_RESET_CONFIRM_URL,
            {
                "uid": str(user.pk),
                "token": default_token_generator.make_token(user),
                "new_password": "123",
                "new_password_confirm": "123",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)

    def test_google_account_cannot_reset_local_password(self):
        user = self.create_user(
            password = None,
            google_id = "google-sub-123",
        )

        response = self.client.post(
            PASSWORD_RESET_CONFIRM_URL,
            {
                "uid": str(user.pk),
                "token": default_token_generator.make_token(user),
                "new_password": NEW_PASSWORD,
                "new_password_confirm": NEW_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)

    def test_inactive_account_cannot_reset_password(self):
        user = self.create_user(
            status_value = User.Status.SUSPENDED,
        )

        response = self.client.post(
            PASSWORD_RESET_CONFIRM_URL,
            {
                "uid": str(user.pk),
                "token": default_token_generator.make_token(user),
                "new_password": NEW_PASSWORD,
                "new_password_confirm": NEW_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)


# ============================================================
# 13. RATE LIMITING
# ============================================================

class ThrottlingTests(AccountsTestCase):

    def test_login_rate_limit_is_enforced(self):
        responses = []

        for _ in range(11):
            response = self.client.post(
                LOGIN_URL,
                {
                    "identifier": "unknown",
                    "password": "Wrong-Password!2026",
                },
                format = "json",
            )
            responses.append(response.status_code)

        self.assertEqual(
            responses[-1],
            status.HTTP_429_TOO_MANY_REQUESTS,
        )

    def test_login_and_registration_have_independent_scopes(self):
        for _ in range(5):
            self.client.post(
                REGISTER_URL,
                {
                    "username": "invalid user!",
                    "email": "invalid@example.com",
                    "password": TEST_PASSWORD,
                    "password_confirm": TEST_PASSWORD,
                },
                format = "json",
            )

        response = self.client.post(
            LOGIN_URL,
            {
                "identifier": "unknown",
                "password": "Wrong-Password!2026",
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_400_BAD_REQUEST)


# ============================================================
# 14. AUTHENTICATION AND PERMISSION CHECKS
# ============================================================

class PermissionTests(AccountsTestCase):

    def test_protected_profile_endpoint_requires_authentication(self):
        response = self.client.get(ME_URL)

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_protected_password_endpoint_requires_authentication(self):
        response = self.client.post(
            PASSWORD_CHANGE_URL,
            {},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_protected_email_change_endpoint_requires_authentication(self):
        response = self.client.post(
            PASSWORD_EMAIL_CHANGE_URL,
            {},
            format = "json",
        )

        self.assertEqual(
            response.status_code,
            status.HTTP_401_UNAUTHORIZED,
        )

    def test_registration_is_public(self):
        response = self.client.post(
            REGISTER_URL,
            {
                "username": "publicuser",
                "first_name": "Public",
                "email": "public@example.com",
                "password": TEST_PASSWORD,
                "password_confirm": TEST_PASSWORD,
            },
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_201_CREATED)

    def test_password_reset_request_is_public(self):
        response = self.client.post(
            PASSWORD_RESET_REQUEST_URL,
            {"email": "unknown@example.com"},
            format = "json",
        )

        self.assertEqual(response.status_code, status.HTTP_200_OK)


# ============================================================
# 15. GOOGLE EMAIL POLICY
# ============================================================

class GoogleEmailPolicyTests(AccountsTestCase):

    def test_gmail_controls_email(self):
        identity = {
            "email": "person@gmail.com",
            "hosted_domain": "",
        }

        self.assertTrue(
            views.google_controls_email_policy(identity)
        )

    def test_matching_workspace_domain_controls_email(self):
        identity = {
            "email": "person@company.example",
            "hosted_domain": "company.example",
        }

        self.assertTrue(
            views.google_controls_email_policy(identity)
        )

    def test_non_matching_workspace_domain_does_not_control_email(self):
        identity = {
            "email": "person@company.example",
            "hosted_domain": "another.example",
        }

        self.assertFalse(
            views.google_controls_email_policy(identity)
        )

    def test_external_email_without_hosted_domain_does_not_control_email(self):
        identity = {
            "email": "person@external.example",
            "hosted_domain": "",
        }

        self.assertFalse(
            views.google_controls_email_policy(identity)
        )


# ============================================================
# END OF ACCOUNTS TEST SUITE
# ============================================================
