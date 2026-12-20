from datetime import timedelta
import logging
import re

from rest_framework_simplejwt.token_blacklist.models import (BlacklistedToken, OutstandingToken)
from rest_framework.permissions import AllowAny, IsAuthenticated
from django.contrib.auth.tokens import default_token_generator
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

from .serializers import (ConfirmEmailChangeSerializer,
    EmailVerificationSerializer,
    GoogleAuthSerializer,
    GoogleEmailChangeSerializer,
    LoginSerializer,
    PasswordChangeSerializer,
    PasswordEmailChangeSerializer,
    ProfileUpdateSerializer,
    RegisterSerializer,
    ResendVerificationSerializer,
    UserSerializer,
    PasswordResetConfirmSerializer,
    PasswordResetRequestSerializer)

from .throttles import AuthRateThrottle
from .models import EmailChangeRequest


User = get_user_model()
logger = logging.getLogger(__name__)

VERIFICATION_SALT = "accounts.email-verification"
VERIFICATION_MAX_AGE = 60 * 60 * 24

EMAIL_CHANGE_SALT = "accounts.email-change"
EMAIL_CHANGE_MAX_AGE = 60 * 60 * 24


def verify_google_token(raw_token):
    client_id = getattr(settings, "GOOGLE_CLIENT_ID", "")

    if not client_id:
        raise ValueError("Google authentication is not configured.")

    payload = google_id_token.verify_oauth2_token(
        raw_token,
        google_requests.Request(),
        client_id,
    )

    if payload.get("iss") not in (
        "accounts.google.com",
        "https://accounts.google.com",
    ):
        raise ValueError("Invalid Google token issuer.")

    google_sub = payload.get("sub")
    email = payload.get("email", "").strip().lower()

    if (
        not google_sub
        or not email
        or payload.get("email_verified") is not True
    ):
        raise ValueError("Google account information is incomplete.")

    return {
        "google_id": google_sub,
        "email": email,
        "first_name": payload.get("given_name", "")[: 75],
        "hosted_domain": (payload.get("hd") or "").lower(),
    }

def invalidate_user_refresh_tokens(user):
    outstanding_tokens = OutstandingToken.objects.filter(
        user = user
    )

    for outstanding_token in outstanding_tokens:
        BlacklistedToken.objects.get_or_create(
            outstanding_token = outstanding_token
        )

def send_email_change_verification(change_request):
    token = signing.dumps(
        {
            "request_id": str(change_request.pk),
            "user_id": str(change_request.user_id),
        },
        salt = EMAIL_CHANGE_SALT,
    )

    send_mail(
        subject = "Confirm your ApiForge email change",
        message = (
            "A request was made to change your ApiForge email address.\n\n"
            "Use the following verification token to confirm the change:\n\n"
            f"{token}\n\n"
            "This token expires in 24 hours.\n"
            "If you did not request this change, you can ignore this email."
        ),
        from_email = settings.DEFAULT_FROM_EMAIL,
        recipient_list = [change_request.new_email],
        fail_silently = False,
    )

def finalize_email_change(change_request):
    with transaction.atomic():
        user = User.objects.select_for_update().get(
            pk = change_request.user_id
        )

        change_request = EmailChangeRequest.objects.select_for_update().get(
            pk = change_request.pk,
            user = user,
        )

        # Expiry is checked after locking the request, so a request cannot
        # pass an earlier check and then be finalized after it expires.
        if change_request.created_at < timezone.now() - timedelta(
            seconds = EMAIL_CHANGE_MAX_AGE
        ):
            raise ValueError("Email-change verification has expired.")

        if User.objects.filter(
            email__iexact = change_request.new_email
        ).exclude(pk = user.pk).exists():
            raise ValueError(
                "An account with this email already exists."
            )

        if change_request.new_google_id:
            if User.objects.filter(
                google_id = change_request.new_google_id
            ).exclude(pk = user.pk).exists():
                raise ValueError(
                    "This Google account is already linked to another account."
                )

        previous_email = user.email
        user.email = change_request.new_email
        user.email_verified = True

        if change_request.new_google_id:
            user.google_id = change_request.new_google_id

            if not change_request.preserve_first_name:
                user.first_name = change_request.new_first_name

        user.save(
            update_fields = [
                "email",
                "email_verified",
                "google_id",
                "first_name",
                "updated_at",
            ]
        )

        invalidate_user_refresh_tokens(user)

        # Notify the previous address after the account change is committed.
        # Delivery failure must not roll back a verified identity change.
        new_email = change_request.new_email
        change_request.delete()
        transaction.on_commit(
            lambda: send_mail(
                subject = "Your ApiForge email address was changed",
                message = (
                    "The email address on your ApiForge account was changed "
                    f"to {new_email}. If you did not make this change, "
                    "contact support immediately."
                ),
                from_email = settings.DEFAULT_FROM_EMAIL,
                recipient_list = [previous_email],
                fail_silently = True,
            )
        )

        return user

def create_email_change_request(user, **defaults):

    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(
            pk = user.pk
        )

        EmailChangeRequest.objects.filter(
            user = locked_user
        ).delete()

        return EmailChangeRequest.objects.create(
            user = locked_user,
            **defaults,
        )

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
        subject = "Verify your ApiForge account",
        message = (
            "Welcome to ApiForge!\n\n"
            "Use the following verification token to verify your email:\n\n"
            f"{token}\n\n"
            "This token expires in 24 hours."
        ),
        from_email = settings.DEFAULT_FROM_EMAIL,
        recipient_list = [user.email],
        fail_silently = False,
    )


class RegisterView(APIView):
    throttle_classes = [AuthRateThrottle]
    throttle_scope = "register"
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = RegisterSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        try:
            # Serializer checks provide friendly errors; database constraints
            # remain the final authority when two requests race.
            with transaction.atomic():
                user = serializer.save()
        except IntegrityError:
            return Response(
                {"detail": "An account with this username or email already exists."},
                status = status.HTTP_409_CONFLICT,
            )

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
    throttle_classes = [AuthRateThrottle]
    throttle_scope = "resend_verification"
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
    throttle_classes = [AuthRateThrottle]
    throttle_scope = "login"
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
            # Read the subject first, then lock the user and validate the
            # refresh token again. Concurrent refresh requests for one user
            # are serialized, preventing both from rotating the same token.
            unverified_refresh = RefreshToken(raw_token)
            user_id_field = settings.SIMPLE_JWT.get("USER_ID_CLAIM", "user_id")
            user_id = unverified_refresh[user_id_field]

            with transaction.atomic():
                user = User.objects.select_for_update().get(
                    **{settings.SIMPLE_JWT.get("USER_ID_FIELD", "id"): user_id}
                )
                old_refresh = RefreshToken(raw_token)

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

def google_controls_email_policy(identity):
    email_domain = identity["email"].rsplit("@", 1)[-1]
    hosted_domain = identity.get("hosted_domain", "")
    return (
        email_domain == "gmail.com"
        or (bool(hosted_domain) and hosted_domain == email_domain)
    )


class GoogleAuthView(APIView):
    throttle_classes = [AuthRateThrottle]
    throttle_scope = "google_auth"
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        serializer = GoogleAuthSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        try:
            identity = verify_google_token(serializer.validated_data["id_token"])
        except ValueError as exc:
            message = str(exc)
            code = (
                status.HTTP_503_SERVICE_UNAVAILABLE
                if "not configured" in message.lower()
                else status.HTTP_401_UNAUTHORIZED
            )
            return Response({"detail": message}, status = code)

        google_sub = identity["google_id"]
        email = identity["email"]
        first_name = identity["first_name"]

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

        # Keep signup and email-change identity policy in one helper.
        google_controls_email = google_controls_email_policy(identity)

        account_status = (
            User.Status.ACTIVE
            if google_controls_email
            else User.Status.PENDING
        )

        user = None
        for attempt in range(5):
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
                break
            except IntegrityError:
                # If email/Google ID was claimed concurrently, this is a real
                # identity conflict. Otherwise retry a fresh username.
                if (
                    User.objects.filter(email__iexact = email).exists()
                    or User.objects.filter(google_id = google_sub).exists()
                ):
                    return Response(
                        {"detail": "An account with these credentials already exists."},
                        status = status.HTTP_409_CONFLICT,
                    )
                if attempt == 4:
                    logger.exception("Could not allocate a unique Google username")
                    return Response(
                        {"detail": "Unable to create an account right now. Please try again."},
                        status = status.HTTP_503_SERVICE_UNAVAILABLE,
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


class PasswordEmailChangeView(APIView):
    throttle_classes = [AuthRateThrottle]
    throttle_scope = "email_change"
    permission_classes = [IsAuthenticated]

    def post(self, request):
        user = request.user

        if user.google_id:
            return Response(
                {
                    "detail": (
                        "Google accounts must authenticate with "
                        "their current and new Google accounts."
                    )
                },
                status = status.HTTP_403_FORBIDDEN,
            )

        serializer = PasswordEmailChangeSerializer(
            data = request.data,
            context = {"request": request},
        )
        serializer.is_valid(raise_exception = True)

        new_email = serializer.validated_data["new_email"]

        try:
            change_request = create_email_change_request(
                user,
                new_email = new_email,
                new_google_id = None,
                new_first_name = "",
                preserve_first_name = True,
            )

        except IntegrityError:
            return Response(
                {"detail": "Unable to create the email-change request."},
                status = status.HTTP_409_CONFLICT,
            )

        try:
            send_email_change_verification(change_request)

        except Exception:
            logger.exception(
                "Could not send email-change verification to user %s",
                user.pk,
            )

            EmailChangeRequest.objects.filter(
                pk = change_request.pk,
                user = user,
            ).delete()

            return Response(
                {
                    "detail": (
                        "Unable to send the verification email right now."
                    )
                },
                status = status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        return Response(
            {
                "detail": (
                    "A verification link has been sent to your new email. "
                    "Your current email remains unchanged until confirmation."
                )
            },
            status = status.HTTP_200_OK,
        )


class GoogleEmailChangeView(APIView):
    throttle_classes = [AuthRateThrottle]
    throttle_scope = "email_change"
    permission_classes = [IsAuthenticated]

    def post(self, request):
        user = request.user

        # This endpoint is exclusively for Google-based accounts.
        if not user.google_id:
            return Response(
                {
                    "detail": (
                        "This endpoint is only for Google-only accounts."
                    )
                },
                status = status.HTTP_403_FORBIDDEN,
            )

        serializer = GoogleEmailChangeSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        # Verify ownership of the current Google account and identity
        # of the Google account that will replace it.
        try:
            old_identity = verify_google_token(
                serializer.validated_data["old_id_token"]
            )

            new_identity = verify_google_token(
                serializer.validated_data["new_id_token"]
            )

        except ValueError:
            return Response(
                {
                    "detail": (
                        "One of the Google identity tokens is invalid "
                        "or expired."
                    )
                },
                status = status.HTTP_401_UNAUTHORIZED,
            )

        # The old token must belong to the currently authenticated user.
        if (
            old_identity["google_id"] != user.google_id
            or old_identity["email"] != user.email.lower()
        ):
            return Response(
                {
                    "detail": (
                        "The current Google identity does not match "
                        "this account."
                    )
                },
                status = status.HTTP_403_FORBIDDEN,
            )

        # Reject attempts to change to the same Google identity.
        if new_identity["google_id"] == user.google_id:
            return Response(
                {
                    "detail": (
                        "This is already your linked Google account."
                    )
                },
                status = status.HTTP_400_BAD_REQUEST,
            )

        # Reject attempts to change to the same email address.
        if new_identity["email"] == user.email.lower():
            return Response(
                {
                    "detail": (
                        "This is already your current email address."
                    )
                },
                status = status.HTTP_400_BAD_REQUEST,
            )

        # The new email must not belong to another account.
        if User.objects.filter(
            email__iexact = new_identity["email"]
        ).exclude(pk = user.pk).exists():
            return Response(
                {
                    "detail": (
                        "An account with this email already exists."
                    )
                },
                status = status.HTTP_409_CONFLICT,
            )

        # The new Google identity must not be linked to another account.
        if User.objects.filter(
            google_id = new_identity["google_id"]
        ).exclude(pk = user.pk).exists():
            return Response(
                {
                    "detail": (
                        "This Google account is already linked "
                        "to another account."
                    )
                },
                status = status.HTTP_409_CONFLICT,
            )

        preserve_name = serializer.validated_data[
            "preserve_first_name"
        ]

        # Initialize this before the try block so exception handling
        # never references an unassigned variable.
        change_request = None

        try:
            # Create a fresh request, replacing any previous pending
            # email-change request for this user.
            change_request = create_email_change_request(
                user,
                new_email = new_identity["email"],
                new_google_id = new_identity["google_id"],
                new_first_name = new_identity["first_name"],
                preserve_first_name = preserve_name,
            )

            # Gmail and matching Google Workspace domains are treated
            # as Google-authoritative under the existing signup policy.
            if google_controls_email_policy(new_identity):
                updated_user = finalize_email_change(change_request)

                response = Response(
                    {
                        "detail": (
                            "Google account updated successfully."
                        ),
                        "user": UserSerializer(updated_user).data,
                        "verification_required": False,
                    },
                    status = status.HTTP_200_OK,
                )

                # The finalization invalidates all refresh tokens.
                clear_refresh_cookie(response)

                return response

            # Other Google-verified domains require an additional
            # verification email before the account is updated.
            send_email_change_verification(change_request)

        except ValueError as exc:
            logger.warning(
                "Google email change rejected for user %s: %s",
                user.pk,
                exc,
            )

            return Response(
                {"detail": str(exc)},
                status = status.HTTP_409_CONFLICT,
            )

        except IntegrityError:
            logger.warning(
                "Google email change uniqueness conflict for user %s",
                user.pk,
            )

            return Response(
                {
                    "detail": (
                        "This email or Google account is already in use."
                    )
                },
                status = status.HTTP_409_CONFLICT,
            )

        except Exception:
            logger.exception(
                "Could not process Google email change for user %s",
                user.pk,
            )

            # Delete only the request created by this operation.
            # Do not accidentally delete a newer request.
            if change_request is not None:
                EmailChangeRequest.objects.filter(
                    pk = change_request.pk,
                    user = user,
                ).delete()

            return Response(
                {
                    "detail": (
                        "Unable to process the email change right now. "
                        "Please try again later."
                    )
                },
                status = status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        return Response(
            {
                "detail": (
                    "A verification email has been sent to your new "
                    "email address. Your current account details "
                    "remain unchanged until verification."
                ),
                "verification_required": True,
            },
            status = status.HTTP_202_ACCEPTED,
        )


class ConfirmEmailChangeView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    def post(self, request):
        serializer = ConfirmEmailChangeSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)

        try:
            payload = signing.loads(
                serializer.validated_data["token"],
                salt = EMAIL_CHANGE_SALT,
                max_age = EMAIL_CHANGE_MAX_AGE,
            )

        except signing.SignatureExpired:
            return Response(
                {"detail": "Email-change verification has expired."},
                status = status.HTTP_400_BAD_REQUEST,
            )

        except signing.BadSignature:
            return Response(
                {"detail": "Invalid email-change verification token."},
                status = status.HTTP_400_BAD_REQUEST,
            )

        try:
            change_request = EmailChangeRequest.objects.get(
                pk = payload["request_id"],
                user_id = payload["user_id"],
            )

        except (
            EmailChangeRequest.DoesNotExist,
            KeyError,
            ValueError,
            TypeError,
        ):
            return Response(
                {
                    "detail": (
                        "This email-change request is invalid "
                        "or has already been completed."
                    )
                },
                status = status.HTTP_400_BAD_REQUEST,
            )

        try:
            user = finalize_email_change(change_request)

        except ValueError as exc:
            return Response(
                {"detail": str(exc)},
                status = status.HTTP_409_CONFLICT,
            )

        except IntegrityError:
            return Response(
                {
                    "detail": (
                        "The email or Google account is already in use."
                    )
                },
                status = status.HTTP_409_CONFLICT,
            )

        response = Response(
            {
                "detail": (
                    "Email address changed successfully. "
                    "Please log in again."
                ),
                "user": UserSerializer(user).data,
            },
            status = status.HTTP_200_OK,
        )

        clear_refresh_cookie(response)

        return response


class PasswordResetRequestView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []
    throttle_classes = [AuthRateThrottle]
    throttle_scope = "password_reset_request"

    def post(self, request):
        serializer = PasswordResetRequestSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)
        email = serializer.validated_data["email"]
        user = User.objects.filter(email__iexact = email).first()

        # Identical response for unknown addresses prevents account discovery.
        if user and user.is_active and not user.google_id:
            token = default_token_generator.make_token(user)
            try:
                send_mail(
                    subject = "Reset your ApiForge password",
                    message = (
                        "A password reset was requested for your ApiForge account.\n\n"
                        f"Account ID: {user.pk}\n"
                        f"Use this token to set a new password:\n\n{token}\n\n"
                        "This token expires according to the Django PASSWORD_RESET_TIMEOUT setting. If you did not request this, ignore this email."
                    ),
                    from_email = settings.DEFAULT_FROM_EMAIL,
                    recipient_list = [user.email],
                    fail_silently = False,
                )
            except Exception:
                logger.exception("Password reset email failed for user %s", user.pk)
                # Keep the public response identical even when delivery fails.
                # Logs retain the operational detail without exposing account state.

        return Response(
            {"detail": "If an eligible account exists, a password reset email has been sent."},
            status = status.HTTP_200_OK,
        )


class PasswordResetConfirmView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []
    throttle_classes = [AuthRateThrottle]
    throttle_scope = "password_reset_confirm"

    def post(self, request):
        serializer = PasswordResetConfirmSerializer(data = request.data)
        serializer.is_valid(raise_exception = True)
        try:
            user_id = serializer.validated_data["uid"]
        except (KeyError, TypeError):
            return Response({"detail": "Invalid password reset request."}, status = status.HTTP_400_BAD_REQUEST)

        try:
            with transaction.atomic():
                user = User.objects.select_for_update().get(pk = user_id)
                if not default_token_generator.check_token(user, serializer.validated_data["token"]):
                    return Response({"detail": "Invalid or expired password reset token."}, status = status.HTTP_400_BAD_REQUEST)
                if user.google_id:
                    return Response(
                        {"detail": "Google accounts must manage passwords through Google."},
                        status = status.HTTP_403_FORBIDDEN,
                    )
                if not user.is_active:
                    return Response({"detail": "This account is not active."}, status = status.HTTP_403_FORBIDDEN)
                user.set_password(serializer.validated_data["new_password"])
                user.save(update_fields = ["password", "updated_at"])
                for token in OutstandingToken.objects.filter(user = user):
                    BlacklistedToken.objects.get_or_create(outstanding_token = token)
        except User.DoesNotExist:
            return Response({"detail": "Invalid password reset token."}, status = status.HTTP_400_BAD_REQUEST)

        response = Response(
            {"detail": "Password reset successfully. Please sign in again."},
            status = status.HTTP_200_OK,
        )
        response.delete_cookie(
            key = "refresh_token", path = "/api/v1/account/",
            samesite = getattr(settings, "REFRESH_COOKIE_SAMESITE", "Lax"),
        )
        return response
