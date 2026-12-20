
import uuid

from django.contrib.auth.models import AbstractBaseUser, PermissionsMixin
from django.contrib.auth.base_user import BaseUserManager
from django.core.validators import RegexValidator
from django.db.models.functions import Lower
from django.db import models


username_validator = RegexValidator(
    regex = r"^[A-Za-z0-9_.-]+$",
    message = "Username may contain only letters, numbers, underscores, periods, and hyphens.",
)


class CustomUserManager(BaseUserManager):

    def get_by_natural_key(self, username):
        return self.get(username__iexact = username)

    def create_user(self, username, email, password = None, **extra_fields):

        if not username or not username.strip():
            raise ValueError("Username is required.")

        username = username.strip()

        username_validator(username)

        if not email or not email.strip():
            raise ValueError("Email is required.")

        email = self.normalize_email(email).strip().lower()

        if "is_active" in extra_fields:
            raise ValueError("Set the account status instead of is_active.")

        extra_fields.setdefault("status", User.Status.PENDING)
        extra_fields.setdefault("email_verified", False)

        user = self.model(
            username = username,
            email = email,
            **extra_fields,
        )

        user.set_password(password)
        user.save(using = self._db)

        return user

    def create_superuser(self, username, email, password = None, **extra_fields):

        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        extra_fields.setdefault("status", User.Status.ACTIVE)
        extra_fields.setdefault("email_verified", True)

        if extra_fields.get("is_staff") is not True:
            raise ValueError("Superuser must have is_staff=True.")

        if extra_fields.get("is_superuser") is not True:
            raise ValueError("Superuser must have is_superuser=True.")

        if extra_fields.get("status") != User.Status.ACTIVE:
            raise ValueError("Superuser must have active status.")

        if extra_fields.get("email_verified") is not True:
            raise ValueError("Superuser email must be verified.")

        return self.create_user(
            username = username,
            email = email,
            password = password,
            **extra_fields,
        )


class User(AbstractBaseUser, PermissionsMixin):

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        ACTIVE = "active", "Active"
        SUSPENDED = "suspended", "Suspended"

    id = models.UUIDField(
        primary_key = True,
        default = uuid.uuid4,
        editable = False,
    )

    username = models.CharField(
    max_length = 85,
    unique = True,
    validators = [username_validator],
    )

    first_name = models.CharField(
        max_length = 75,
        blank = True,
    )

    email = models.EmailField(
        max_length = 150,
    )

    google_id = models.CharField(
        max_length = 255,
        unique = True,
        null = True,
        blank = True,
    )

    status = models.CharField(
        max_length = 20,
        choices = Status.choices,
        default = Status.PENDING,
    )

    email_verified = models.BooleanField(
        default = False,
    )

    is_staff = models.BooleanField(
        default = False,
    )

    date_joined = models.DateTimeField(
        auto_now_add = True,
    )

    updated_at = models.DateTimeField(
        auto_now = True,
    )

    objects = CustomUserManager()

    USERNAME_FIELD = "username"

    REQUIRED_FIELDS = ["email"]

    @property
    def is_active(self):
        return (
            self.status == self.Status.ACTIVE
            and self.email_verified
        )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                Lower("username"),
                name = "accounts_user_username_ci_unique",
            ),
            models.UniqueConstraint(
                Lower("email"),
                name = "accounts_user_email_ci_unique",
            ),
        ]

        indexes = [
            models.Index(
                fields = ["status"],
                name = "accounts_user_status_idx",
            ),
        ]

    def __str__(self):
        return self.username

class EmailChangeRequest(models.Model):

    id = models.UUIDField(
        primary_key = True,
        default = uuid.uuid4,
        editable = False,
    )

    user = models.OneToOneField(
        User,
        on_delete = models.CASCADE,
        related_name = "email_change_request",
    )

    new_email = models.EmailField(max_length = 150)

    # Used only when changing the Google identity.
    new_google_id = models.CharField(
        max_length = 255,
        null = True,
        blank = True,
    )

    new_first_name = models.CharField(
        max_length = 75,
        blank = True,
    )

    preserve_first_name = models.BooleanField(default = True)

    created_at = models.DateTimeField(auto_now_add = True)

    def __str__(self):
        return f"{self.user.username}: {self.new_email}"
