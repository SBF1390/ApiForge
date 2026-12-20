from datetime import timedelta
import logging
import re

from rest_framework_simplejwt.token_blacklist.models import (
    BlacklistedToken,
    OutstandingToken,
)
from rest_framework.permissions import AllowAny, IsAuthenticated
from google.auth.transport import requests as google_requests
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken
from django.views.decorators.csrf import csrf_protect
from google.oauth2 import id_token as google_id_token
from django.utils.decorators import method_decorator
from django.db import IntegrityError, transaction
from django.contrib.auth import get_user_model
from django.middleware.csrf import get_token
from rest_framework.response import Response
from rest_framework.views import APIView
from django.core.mail import send_mail
from django.utils import timezone
from rest_framework import status
from django.conf import settings
from django.core import signing

from .serializers import (EmailVerificationSerializer, GoogleAuthSerializer,
    LoginSerializer, PasswordChangeSerializer,
    ProfileUpdateSerializer, RegisterSerializer,
    ResendVerificationSerializer, UserSerializer)

User = get_user_model()
logger = logging.getLogger(__name__)

VERIFICATION_SALT = "accounts.email-verification"
VERIFICATION_MAX_AGE = 60 * 60 * 24


def set_refresh_cookie(response, refresh_token):
    refresh_lifetime = settings.SIMPLE_JWT["REFRESH_TOKEN_LIFETIME"]

    response.set_cookie(
        key = "refresh_token",
        value = str(refresh_token),
        max_age = int(refresh_lifetime.total_seconds()),
        httponly = True,
        secure = not settings.DEBUG,
        samesite = getattr(
            settings,
            "REFRESH_COOKIE_SAMESITE",
            "Lax",
        ),
        path = "/api/v1/account/",
    )


def clear_refresh_cookie(response):
    response.delete_cookie(
        key = "refresh_token",
        path = "/api/v1/account/",
        samesite = getattr(
            settings,
            "REFRESH_COOKIE_SAMESITE",
            "Lax",
        ),
    )


def set_csrf_cookie(response, request):
    response.set_cookie(
        key = settings.CSRF_COOKIE_NAME,
        value = get_token(request),
        secure = not settings.DEBUG,
        samesite = getattr(settings, "CSRF_COOKIE_SAMESITE", "Lax"),
    )


def send_verification_email(user):
    token = signing.dumps(
        {"user_id": str(user.pk)},
        salt = VERIFICATION_SALT,
    )

    send_mail(
        subject = "Verify your API Manager account",
        message = (
            "Welcome to API Manager!\n\n"
            "Use the following verification token to verify your email:\n\n"
            f"{token}\n\n"
            "This token expires in 24 hours."
        ),
        from_email = settings.DEFAULT_FROM_EMAIL,
        recipient_list = [user.email],
        fail_silently = False,
    )


class RegisterView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = RegisterSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        user = serializer.save()

        try:
            send_verification_email(user)
        except Exception:
            logger.exception(
                "Could not send verification email to user %s",
                user.pk,
            )

            return Response(
                {
                    "detail": (
                        "Your account was created, but the verification "
                        "email could not be sent. Please contact support."
                    ),
                    "user": UserSerializer(user).data,
                },
                status = status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        return Response(
            {
                "detail": (
                    "Account created. Check your email "
                    "for the verification token."
                ),
                "user": UserSerializer(user).data,
            },
            status = status.HTTP_201_CREATED,
        )


class VerifyEmailView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = EmailVerificationSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        token = serializer.validated_data["token"]

        try:
            payload = signing.loads(
                token,
                salt = VERIFICATION_SALT,
                max_age = VERIFICATION_MAX_AGE,
            )
        except signing.SignatureExpired:
            return Response(
                {"detail": "Verification token has expired."},
                status = status.HTTP_400_BAD_REQUEST,
            )
        except signing.BadSignature:
            return Response(
                {"detail": "Invalid verification token."},
                status = status.HTTP_400_BAD_REQUEST,
            )

        try:
            user = User.objects.get(pk = payload["user_id"])
        except (User.DoesNotExist, KeyError, ValueError):
            return Response(
                {"detail": "Invalid verification token."},
                status = status.HTTP_400_BAD_REQUEST,
            )

        if user.status == User.Status.SUSPENDED:
            return Response(
                {"detail": "This account is suspended."},
                status = status.HTTP_403_FORBIDDEN,
            )

        if user.email_verified:
            return Response(
                {"detail": "Email is already verified."},
                status = status.HTTP_200_OK,
            )

        user.email_verified = True
        user.status = User.Status.ACTIVE
        user.save(update_fields = ["email_verified", "status", "updated_at"])

        return Response(
            {
                "detail": "Email verified successfully. You can now log in."
            },
            status = status.HTTP_200_OK,
        )

class ResendVerificationView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = ResendVerificationSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        email = serializer.validated_data["email"]

        user = User.objects.filter(email__iexact = email).first()

        # Return the same response whether the account exists or not.
        # This avoids revealing registered email addresses.
        if (
            user
            and not user.email_verified
            and user.status == User.Status.PENDING
        ):
            try:
                send_verification_email(user)
            except Exception:
                logger.exception(
                    "Could not resend verification email to user %s",
                    user.pk,
                )

                return Response(
                    {"detail": "Unable to send verification email right now."},
                    status = status.HTTP_503_SERVICE_UNAVAILABLE,
                )

        return Response(
            {
                "detail": (
                    "If an eligible account exists, "
                    "a verification email has been sent."
                )
            },
            status = status.HTTP_200_OK,
        )

class LoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = LoginSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        user = serializer.validated_data["user"]

        refresh = RefreshToken.for_user(user)

        response = Response(
            {
                "detail": "Login successful.",
                "access": str(refresh.access_token),
                "user": UserSerializer(user).data,
            },
            status = status.HTTP_200_OK,
        )

        set_refresh_cookie(response, refresh)
        set_csrf_cookie(response, request)

        return response


@method_decorator(csrf_protect, name = "dispatch")
class RefreshView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        raw_token = request.COOKIES.get("refresh_token")

        if not raw_token:
            return Response(
                {"detail": "Refresh token is missing."},
                status = status.HTTP_401_UNAUTHORIZED,
            )

        try:
            old_refresh = RefreshToken(raw_token)
            user_id_field = settings.SIMPLE_JWT.get(
                "USER_ID_CLAIM",
                "user_id",
            )
            user_id = old_refresh[user_id_field]

            user = User.objects.get(
                **{
                    settings.SIMPLE_JWT.get("USER_ID_FIELD", "id"): user_id
                }
            )

            if not user.is_active:
                old_refresh.blacklist()

                response = Response(
                    {"detail": "This account is not active."},
                    status = status.HTTP_403_FORBIDDEN,
                )
                clear_refresh_cookie(response)
                return response

            old_refresh.blacklist()
            new_refresh = RefreshToken.for_user(user)

            response = Response(
                {"access": str(new_refresh.access_token)},
                status = status.HTTP_200_OK,
            )

            set_refresh_cookie(response, new_refresh)
            set_csrf_cookie(response, request)

            return response

        except (TokenError, User.DoesNotExist, KeyError, ValueError):
            response = Response(
                {"detail": "Refresh token is invalid or expired."},
                status = status.HTTP_401_UNAUTHORIZED,
            )
            clear_refresh_cookie(response)
            return response

@method_decorator(csrf_protect, name = "dispatch")
class LogoutView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        raw_token = request.COOKIES.get("refresh_token")

        if raw_token:
            try:
                RefreshToken(raw_token).blacklist()
            except TokenError:
                pass

        response = Response(
            {"detail": "Logout successful."},
            status = status.HTTP_200_OK,
        )

        clear_refresh_cookie(response)
        return response


class MeView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(UserSerializer(request.user).data)

    def patch(self, request):
        serializer = ProfileUpdateSerializer(
            request.user,
            data = request.data,
            partial = True,
        )
        serializer.is_valid(raise_exception = True)
        serializer.save()

        return Response(UserSerializer(request.user).data)


class PasswordChangeView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        # Google-only accounts cannot change passwords locally.
        if request.user.google_id:
            return Response(
                {
                    "detail": (
                        "Password changes are unavailable for Google accounts. "
                        "Manage your password through Google."
                    )
                },
                status = status.HTTP_403_FORBIDDEN,
            )

        serializer = PasswordChangeSerializer(
            data = request.data,
            context = {"request": request},
        )
        serializer.is_valid(raise_exception = True)

        with transaction.atomic():
            request.user.set_password(
                serializer.validated_data["new_password"]
            )
            request.user.save(
                update_fields = ["password", "updated_at"]
            )

            # Invalidate every outstanding refresh token for this user.
            outstanding_tokens = OutstandingToken.objects.filter(
                user = request.user
            )

            for outstanding_token in outstanding_tokens:
                BlacklistedToken.objects.get_or_create(
                    outstanding_token = outstanding_token
                )

        response = Response(
            {"detail": "Password changed successfully. Please log in again."},
            status = status.HTTP_200_OK,
        )

        clear_refresh_cookie(response)
        return response


def generate_google_username(email):
    local_part = email.split("@", 1)[0]

    base = re.sub(
        r"[^A-Za-z0-9_.-]",
        "",
        local_part,
    )[: 70] or "google_user"

    username = base
    suffix = 1

    while User.objects.filter(username__iexact = username).exists():
        username = f"{base[:70]}_{suffix}"
        suffix += 1

    return username


class GoogleAuthView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        serializer = GoogleAuthSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        client_id = getattr(settings, "GOOGLE_CLIENT_ID", "")

        if not client_id:
            logger.error("GOOGLE_CLIENT_ID is not configured.")

            return Response(
                {"detail": "Google authentication is not configured."},
                status = status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        raw_token = serializer.validated_data["id_token"]

        try:
            payload = google_id_token.verify_oauth2_token(
                raw_token,
                google_requests.Request(),
                client_id,
            )
        except ValueError:
            return Response(
                {"detail": "Invalid or expired Google token."},
                status = status.HTTP_401_UNAUTHORIZED,
            )

        # Verify the token issuer explicitly.
        if payload.get("iss") not in (
            "accounts.google.com",
            "https://accounts.google.com",
        ):
            return Response(
                {"detail": "Invalid Google token issuer."},
                status = status.HTTP_401_UNAUTHORIZED,
            )

        google_sub = payload.get("sub")
        email = payload.get("email", "").strip().lower()
        email_verified = payload.get("email_verified") is True
        first_name = payload.get("given_name", "")[: 75]

        if not google_sub or not email or not email_verified:
            return Response(
                {"detail": "Google account information is incomplete or unverified."},
                status = status.HTTP_400_BAD_REQUEST,
            )

        # First, find an account already linked to this Google identity.
        user = User.objects.filter(google_id = google_sub).first()

        if user:
            if user.status == User.Status.SUSPENDED:
                return Response(
                    {"detail": "This account is suspended."},
                    status = status.HTTP_403_FORBIDDEN,
                )

            if not user.is_active:
                return Response(
                    {"detail": "This account is not active yet."},
                    status = status.HTTP_403_FORBIDDEN,
                )

            return self.create_login_response(user)

        # Never silently link a Google identity to an existing
        # password-based account just because the email matches.
        existing_user = User.objects.filter(
            email__iexact = email
        ).first()

        if existing_user:
            return Response(
                {
                    "detail": (
                        "An account with this email already exists. "
                        "Sign in using that account before linking Google."
                    )
                },
                status = status.HTTP_409_CONFLICT,
            )

        email_domain = email.rsplit("@", 1)[-1]

        # Google is authoritative for Gmail addresses and verified
        # Google Workspace addresses with a matching hosted domain.
        hosted_domain = (payload.get("hd") or "").lower()

        google_controls_email = (
            email_domain == "gmail.com"
            or (
                bool(hosted_domain)
                and hosted_domain == email_domain
            )
        )

        account_status = (
            User.Status.ACTIVE
            if google_controls_email
            else User.Status.PENDING
        )

        try:
            with transaction.atomic():
                user = User.objects.create_user(
                    username = generate_google_username(email),
                    email = email,
                    password = None,
                    first_name = first_name,
                    google_id = google_sub,
                    status = account_status,
                    email_verified = google_controls_email,
                )

        except IntegrityError:
            # A concurrent registration may have claimed this email
            # or Google identity.
            return Response(
                {"detail": "An account with these credentials already exists."},
                status = status.HTTP_409_CONFLICT,
            )

        if not google_controls_email:
            try:
                send_verification_email(user)
            except Exception:
                logger.exception(
                    "Google account created, but verification email failed for %s",
                    user.pk,
                )

                return Response(
                    {
                        "detail": (
                            "Account created, but email verification "
                            "could not be sent. Please try again later."
                        )
                    },
                    status = status.HTTP_503_SERVICE_UNAVAILABLE,
                )

            return Response(
                {
                    "detail": (
                        "Account created. Verify your email before signing in."
                    ),
                    "verification_required": True,
                },
                status = status.HTTP_202_ACCEPTED,
            )

        return self.create_login_response(user)

    def create_login_response(self, user):
        refresh = RefreshToken.for_user(user)

        response = Response(
            {
                "detail": "Google sign-in successful.",
                "access": str(refresh.access_token),
                "user": UserSerializer(user).data,
            },
            status = status.HTTP_200_OK,
        )

        set_refresh_cookie(response, refresh)
        set_csrf_cookie(response, self.request)

        return response
