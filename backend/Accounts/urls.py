from django.urls import path

from .views import (
    LoginView,
    LogoutView,
    MeView,
    PasswordChangeView,
    RefreshView,
    RegisterView,
    ResendVerificationView,
    VerifyEmailView,
    GoogleAuthView,
    PasswordEmailChangeView,
    ConfirmEmailChangeView,
    GoogleEmailChangeView
)


urlpatterns = [
    path("register/", RegisterView.as_view(), name = "register"),
    path("verify-email/", VerifyEmailView.as_view(), name = "verify-email"),
    path("login/", LoginView.as_view(), name = "login"),
    path("refresh/", RefreshView.as_view(), name = "refresh"),
    path("logout/", LogoutView.as_view(), name = "logout"),
    path("me/", MeView.as_view(), name = "me"),
    path("password/change/", PasswordChangeView.as_view(), name = "password-change",),
    path("resend-verification/", ResendVerificationView.as_view(), name = "resend-verification",),
    path("google/", GoogleAuthView.as_view(), name = "google-auth"),
    path("email/change/password/", PasswordEmailChangeView.as_view(), name = "email-change-password",),
    path("email/change/google/", GoogleEmailChangeView.as_view(), name = "email-change-google",),
    path("email/change/confirm/", ConfirmEmailChangeView.as_view(), name = "email-change-confirm",),
]
